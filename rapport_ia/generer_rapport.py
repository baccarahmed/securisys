#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
generer_rapport.py — « Résumé IA » : rapport d'audit en français (NLG)
======================================================================
Plateforme de sécurisation d'entreprise — Prototype
Phase 3, Étape 9.

Objectif : produire un document d'audit LISIBLE destiné à la direction,
à partir des métriques objectives de la plateforme. C'est le volet
« interprétation » du prototype — l'équivalent du résumé qu'un analyste
SOC rédigerait au pied de chaque démonstration.

CHOIX DE MISE EN ŒUVRE (libre et open-source) :
  - la génération est faite par GÉNÉRATION DE LANGAGE PAR RÈGLES (NLG) :
    chaque chiffre est injecté dans des gabarits de phrases choisis selon
    la valeur observée. Aucune boîte noire, aucune clé API, exécution 100 %
    locale, résultats reproductibles à l'identique ;
  - l'architecture garde une porte d'entrée NETTE (fonction `phrases()`)
    pour brancher plus tard un appel LLM externe (API d'OpenRouter,
    Ollama local…) sans toucher à la chaîne de calcul.

USAGE :
  python generer_rapport.py
  python generer_rapport.py --sortie ../../docs/rapport_audit_2026.md
  python generer_rapport.py --moteur llm     # synthèse par Ollama (local)
  python generer_rapport.py --moteur auto    # Ollama sinon repli NLG
"""

from __future__ import annotations

import argparse
import os
import sys
from datetime import date

import pandas as pd

RACINE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ANOM = os.path.join(RACINE, "ai_modules", "anomaly_detection", "data")
EMAIL = os.path.join(RACINE, "email_security", "data")

MOTIFS_LIBELLES = {
    "volume_extreme": "dépassement volumétrique",
    "tentatives_multiples": "force brute (≥ 5 tentatives)",
    "ip_externe": "adresse IP hors réseau",
    "catalogue_sensible": "accès à un catalogue classifié",
    "action_inattendue": "action jamais vue sur la fenêtre saine",
}

RECOMMANDATIONS_PRIORITAIRES = [
    ("1. Renforcer le contrôle des exports de masse",
     "Déclencher une alerte dès qu'un volume dépasse 5 écarts-types (MAD) de "
     "sa médiane d'action — le comportement des exports doit pouvoir être "
     "atténué avant le départ de l'administrateur."),
    ("2. Cadrer les accès réseau et les horaires",
     "Restreindre l'accès aux plages internes, surveiller les connexions "
     "nocturnes et les week-ends — le vecteur d'exfiltration n° 1 du jeu de "
     "données (dumps 2-4 h du matin)."),
    ("3. Appliquer la politique RLS sur les catalogues sensibles",
     "La classification des documents (déjà testée en Phase 1) doit devenir "
     "la barrière de premier rang : un accès transversal à "
     "« documents_secrets » est refusé par la base, en amont du détecteur."),
    ("4. Déployer le second facteur d'authentification",
     "Le MFA TOTP (Phase 1) neutralise le rejeu d'un mot de passe périmé — "
     "y compris le scénario « force brute réussie » du corpus."),
    ("5. Filtrer et analyser les courriels entrants",
     "Maintenir le filtre TF-IDF + régression logistique en tête de file, "
     "adapter les gabarits de vigilance à chaque nouvelle campagne observée."),
]


def charger(nom: str, dossier: str) -> pd.DataFrame:
    chemin = os.path.join(dossier, nom)
    if not os.path.exists(chemin):
        raise FileNotFoundError(f"Fichier manquant : {chemin} — exécutez la "
                                f"chaîne amont (Phase 2).")
    return pd.read_csv(chemin, encoding="utf-8")


# ---------------------------------------------------------------------
# Métriques (pur calcul, pas de génération)
# ---------------------------------------------------------------------
def collecter_metriques() -> dict:
    lot = charger("anomalies_detectees.csv", ANOM)
    scores = charger("logs_scores.csv", ANOM)
    verdicts = charger("verdicts.csv", EMAIL)
    corpus = charger("emails_2026.csv", EMAIL)

    # ---- moteur de détection ----
    y_reel = lot["est_anomalie"]
    y_pred = lot["alerte_ensemble"]
    vp = int((lot[y_reel == 1]["alerte_ensemble"] == 1).sum())
    nb_reel = int(y_reel.sum())
    precision = vp / max(1, int(y_pred.sum()))
    rappel = vp / max(1, nb_reel)
    motifs = {m: int(lot[f"motif_{m}"].sum())
              for m in MOTIFS_LIBELLES if f"motif_{m}" in lot}
    isol = int(lot["detection_isolation_forest"].sum())

    # ---- anti-phishing ----
    nb_courriels = int((verdicts["verdict"]).notna().sum())
    nb_hame = int((verdicts["verdict"] == "HAMEÇONNAGE").sum())
    nb_suspects = int((verdicts["verdict"] == "SUSPECT").sum())
    rappel_courriel = None
    if "label_phishing" in verdicts:
        reels = int((verdicts["label_phishing"] == 1).sum())
        signal = ((verdicts["verdict"] == "HAMEÇONNAGE")
                  | (verdicts["verdict"] == "SUSPECT"))
        rappel_courriel = int((verdicts["label_phishing"] == 1)[signal].sum()) \
            / max(1, reels), reels

    return {
        "date": date.today().strftime("%d/%m/%Y"),
        "nb_vev": len(scores), "nb_vev_anom": int(scores["est_anomalie"].sum()),
        "nb_lot": len(lot), "nb_lot_anom": nb_reel,
        "nb_alertes": int(y_pred.sum()), "vp": vp,
        "precision": precision, "rappel": rappel,
        "iso_seul": isol, "playbook_seul": int(y_pred.sum()) - isol,
        "motifs": motifs,
        "nb_courriels": nb_courriels, "nb_hame": nb_hame,
        "nb_suspects": nb_suspects, "rappel_courriel": rappel_courriel,
    }


# ---------------------------------------------------------------------
# Générateur NLG (règles explicables) — point d'injection LLM futur
# ---------------------------------------------------------------------
def phrases(m: dict) -> str:
    """Construit au paragraphe de synthèse exécutive (NLG par règles)."""
    d = []
    if m["rappel"] >= 0.95:
        d.append(f"Le moteur de détection a signalé {m['nb_alertes']} événements "
                 f"suspects sur {m['nb_lot']} récemment examinés et en a retenu "
                 f"{m['vp']} réellement anormaux ({m['rappel']:.0%} des "
                 f"{m['nb_lot_anom']} attaques injectées), sans tromperie sur "
                 f"le lot ({m['precision']:.0%} de précision).")
    elif m["rappel"] >= 0.5:
        d.append(f"Le moteur de détection a intercepté {m['vp']} événements "
                 f"suspects sur {m['nb_lot_anom']} anomalies injectées "
                 f"({m['rappel']:.0%} de rappel), au prix d'une vigilance "
                 f"encore à affiner ({m['precision']:.0%} de précision).")
    else:
        d.append(f"La détection statistique seule laisse passer une part "
                 f"importante des attaques ({m['rappel']:.0%} de rappel) ; "
                 f"c'est précisément le cas que le playbook SIEM référence.")

    if m["rappel_courriel"]:
        d.append(f"Sur {m['nb_courriels']} courriels analysés, le filtre "
                 f"anti-phishing a bloqué {m['nb_hame']} messages et "
                 f"suspendu {m['nb_suspects']} — rappel de "
                 f"{m['rappel_courriel'][0]:.0%} sur les "
                 f"{m['rappel_courriel'][1]} attaques du corpus ; la décision "
                 f"reste explicable terme à terme.")
    else:
        d.append(f"Sur {m['nb_courriels']} courriels analysés, {m['nb_hame']} "
                 f"ont été bloqués et {m['nb_suspects']} suspendus pour examen.")

    if m["iso_seul"] and m["playbook_seul"]:
        d.append(f"Le duo Isolation Forest ({m['iso_seul']} alertes) + playbook "
                 f"SIEM ({m['playbook_seul']} alertes complémentaires) "
                 f"constitue le socle de détection : la complémentarité typique "
                 f"d'un SOC (le statistique repère l'inédit, le playbook "
                 f"sécurise le rituel).")
    return "\n".join(d)


def tableau_motifs(m: dict) -> str:
    lignes = ["| Motif déclenché | Alerte(s) |",
              "|---|---:|"]
    for motif, libelle in MOTIFS_LIBELLES.items():
        lignes.append(f"| {libelle} | {m['motifs'].get(motif, 0)} |")
    return "\n".join(lignes)


def assembler(m: dict, resume_exe: str | None = None,
              note_ia: str = "") -> str:
    corps_recos = "\n".join(f"- **{titre}.** {texte}"
                            for titre, texte in RECOMMANDATIONS_PRIORITAIRES)
    synth = resume_exe or phrases(m)
    note = note_ia or (
        "Ce texte est produit par **génération de langage par règles (NLG)** : "
        "toutes les phrases proviennent de gabarits pilotés par les chiffres "
        "observés, aucune intelligence artificielle générative n'est sollicitée "
        "(choix libre / open-source / zéro API). Une porte d'injection est "
        "prévue pour un LLM local (Ollama) — voir « --moteur llm ».")
    return f"""# Rapport d'audit — Securisys-Demo

**Date :** {m['date']} · **Chaîne de traitement :** Phase 1 (RLS, TLS, MFA) + Phase 2 (détection, anti-phishing) · **Environnement :** prototype sur jeu de données simulé.

## 1. Synthèse exécutive

{synth}

## 2. Chiffres clés

| Indicateur | Valeur |
|---|---:|
| Événements d'accès générés (chronique) | {m['nb_vev']:,} (dont {m['nb_vev_anom']} anomalies) |
| Événements du « lot frais » surveillé | {m['nb_lot']:,} |
| Alertes émises (union des étages) | {m['nb_alertes']} |
| Anomalies réelles du lot / rapportées | {m['nb_lot_anom']} / {m['vp']} |
| Précision du moteur (lot frais) | {m['precision']:.0%} |
| Rappel du moteur (lot frais) | {m['rappel']:.0%} |
| Courriels analysés / hameçonnages bloqués | {m['nb_courriels']} / {m['nb_hame']} |
| Suspects mis de côté pour tri humain | {m['nb_suspects']} |

## 3. Détection d'anomalies en base

Répartition des motifs déclenchés sur le lot frais :

{tableau_motifs(m)}

Répartition des alertes par étage : Isolation Forest **{m['iso_seul']}**,
playbook SIEM **{m['playbook_seul']}**. L'Isolation Forest excelle sur les
déviations volumétriques et horaires ; le playbook couvre les comportements
« dans les clous » (catalogue classifié, force brute, action inédite) que la
statistique seule ne peut, par construction, isoler (voir la synthèse du
projet).

## 4. Anti-phishing

Le filtre « bag-of-words probabiliste » (TF-IDF + régression logistique) a
examiné {m['nb_courriels']} messages :
- blocage direct : {m['nb_hame']} ;
- suspension pour examen humain : {m['nb_suspects']}.
""" + (f"- rappel sur les attaques réelles : {m['rappel_courriel'][0]:.0%} "
      f"des {m['rappel_courriel'][1]} injectées\n" if m["rappel_courriel"] else "") + """
La décision demeure transparente : les termes qui poussent vers une
étiquette sont affichés (ex. « http », « mot passe », « cliquez »).

## 5. Recommandations priorisées

""" + corps_recos + """

## 6. Limites et hypothèses

- Jeu de données **entièrement simulé** : les indicateurs ci-dessus quantifient
  des capacités de la chaîne, pas une maturité face à un trafic réel.
- Le détecteur est non supervisé mais ses seuils de playbook dépendent de la
  **fenêtre de référence** (90 jours sains) : toute dérive durable du trafic
  oblige à ré-entraîner.
- Le filtre anti-phishing s'appuie sur le contenu textuel ; les campagnes
  « drops » (images, pièces jointes) échappent au bag-of-words : c'est un axe
  d'extension évident.

## 7. Note IA (méthode de ce rapport)

""" + note + """
"""


def main() -> None:
    try:
        sys.stdout.reconfigure(encoding="utf-8")
    except (AttributeError, ValueError):
        pass

    try:
        from moteur_llm import moteur
    except ImportError:       # pragma: no cover — module voisin absent
        moteur = None

    args = _parser()
    metriques = collecter_metriques()

    try:
        if moteur is not None and args.moteur != "regles":
            resume, etiquette = moteur(metriques, choix=args.moteur,
                                       modele=args.modele)
            if "LLM" in etiquette:
                note_ia = (f"La synthèse exécutive a été rédigée par le LLM "
                           f"local « {args.modele} » (Ollama) à partir d'un "
                           f"JSON d'AGREGATS uniquement — les données brutes "
                           f"n'ont jamais quitté le poste ; le calcul des "
                           f"métriques reste 100 % local et déterministe.")
            else:
                note_ia = ""
        else:
            resume, etiquette = phrases(metriques), "NLG (déterministe)"
            note_ia = ""
    except RuntimeError as exc:
        raise SystemExit(f"[moteur] {exc}")

    texte = assembler(metriques, resume_exe=resume, note_ia=note_ia)

    chemin = args.sortie or os.path.join(RACINE, "docs", "rapport_audit_2026.md")
    os.makedirs(os.path.dirname(chemin), exist_ok=True)
    with open(chemin, "w", encoding="utf-8") as f:
        f.write(texte)

    print("Rapport d'audit généré :", chemin)
    print("\n--- Extrait (synthèse exécutive) ---")
    print(resume)


def _parser() -> argparse.Namespace:
    p = argparse.ArgumentParser(description=__doc__.splitlines()[2])
    p.add_argument("--sortie", default=None,
                   help="Chemin du fichier markdown (défaut : docs/rapport_audit_2026.md).")
    p.add_argument("--moteur", choices=["regles", "llm", "auto"],
                   default="regles",
                   help="Moteur de synthèse : regles (NLG, défaut), llm "
                        "(Ollama requis), auto (Ollama sinon repli NLG).")
    p.add_argument("--modele", default="llama3.2",
                   help="Modèle Ollama utilisé (si --moteur llm/auto).")
    return p.parse_args()


if __name__ == "__main__":
    main()