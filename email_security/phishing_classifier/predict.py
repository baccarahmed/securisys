#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
predict.py — Correction en temps réel d'un courriel isolé ou d'un lot
=====================================================================
Plateforme de sécurisation d'entreprise — Prototype
Phase 2, Étape 7 — Mise à jour Septembre 2026.

Changements 2026-09 :
  · AVANT classif : on passe par extraire_texte_visible() pour ne JAMAIS
    donner de balises HTML, d'attributs href, de fragments CSS au TF-IDF.
  · EN + de la requalification À LA HAUSSE (règles domaine), on applique
    une requalification À LA BAISSE symétrique via requalifier_vers_le_bas()
    qui nécessite expéditeur + SPF/DKIM/DMARC valides (whitelist domaines).
  · SEUIL_SUR / SEUIL_DOUBLE recalibrés sur le nouveau corpus enrichi.

Modes :
  --text "..."      classe un unique message passé en argument ;
  --csv lot.csv     classe chaque ligne (colonnes « sujet », « corps »
                    éventuellement concaténées) et la recopie augmentée ;
  --interactif      invite de saisie jusqu'à « q ».

USAGE :
  python predict.py --text "votre compte est bloque, cliquez ..."
  python predict.py --csv ../data/emails_2026.csv
"""

from __future__ import annotations

import argparse
import os
import sys

import joblib
import pandas as pd

RACINE_MODULE = os.path.dirname(os.path.dirname(os.path.dirname(
    os.path.abspath(__file__)
)))
if RACINE_MODULE not in sys.path:
    sys.path.insert(0, RACINE_MODULE)
try:
    from extractors import extraire_texte_visible
except ImportError:  # pragma: no cover
    def extraire_texte_visible(x): return x or ""

try:
    from . import regles_domaines as rd
except ImportError:  # Exécution directe depuis le dossier du module.
    import regles_domaines as rd

RACINE = os.path.dirname(os.path.abspath(__file__))

# =====================================================================
# SEUILS RECALIBRÉS Septembre 2026 sur corpus 680 emails + texte visible
# (avant 0.70 / 0.35, ajustés pour conserver le rappel sur les newsletters)
# =====================================================================
SEUIL_SUR = 0.65     # hameçonnage quasi certain (légère baisse post enrichissement)
SEUIL_DOUBLE = 0.30  # en dessous : message sain ; entre : douteux


def verdict(probabilite: float) -> str:
    if probabilite >= SEUIL_SUR:
        return "HAMEÇONNAGE"
    if probabilite <= SEUIL_DOUBLE:
        return "SAIN"
    return "SUSPECT"


def termes_qui_penchent(texte_visible: str, vectoriseur, coefficients: list) -> list[str]:
    """
    Le FAT 5 des termes (mots ou bigrammes) PRÉSENTS dans le TEXTE VISIBLE,
    triés par poids décroissant du logit. Réservé aux termes « votants » > 0.
    """
    contenu = vectoriseur.transform([texte_visible]).tocoo()
    noms = vectoriseur.get_feature_names_out()
    poids = [(noms[col], float(coefficients[col]))
             for _, col, _ in zip(contenu.row, contenu.col, contenu.data)]
    poids = sorted(poids, key=lambda t: t[1], reverse=True)
    return [f"{mot} ({p:+.2f})" for mot, p in poids[:5] if p > 0]


def classe(
    texte_brut: str,
    modele,
    vectoriseur,
    expediteur_brut: str = "",
    auth_headers: dict | None = None,
) -> tuple[float, str, list[str], list[str]]:
    """
    Pipeline complet de classification :
      1. extrait le TEXTE VISIBLE (pas HTML)
      2. TF-IDF → Régression logistique → probabilité + verdict
      3. requalification À LA HAUSSE : signal domaine
      4. requalification SYMÉTRIQUE À LA BAISSE : si expéditeur whitelisté
         + SPF/DKIM/DMARC valides + probabilité pas trop haute.

    Retourne : (proba, verdict_final, top_termes, [raisons_requalification])
    """
    tv = extraire_texte_visible(texte_brut)
    p = float(modele.predict_proba(vectoriseur.transform([tv]))[0, 1])
    v = verdict(p)
    top = termes_qui_penchent(tv, vectoriseur, list(modele.coef_[0]))
    raisons_requal: list[str] = []

    # Requalification à la HAUSSE
    signal = rd.analyser(texte_brut)
    v_apres_hausse = rd.requalifier(v, signal["marque"])
    if v_apres_hausse != v:
        raisons_requal.append(
            "Signal domaine détecté : " + " | ".join(signal["raisons"][:2])
            + " → " + v + " → " + v_apres_hausse
        )
    v = v_apres_hausse

    # (NEW) Requalification à la BAISSE (symétrique, via confiance)
    if expediteur_brut:
        v_apres_baisse, raisons = rd.requalifier_vers_le_bas(
            v, expediteur_brut, auth_headers, p
        )
        raisons_requal.extend(raisons)
        v = v_apres_baisse

    return p, v, top, raisons_requal


def main() -> None:
    try:
        sys.stdout.reconfigure(encoding="utf-8")
        sys.stderr.reconfigure(encoding="utf-8")
    except (AttributeError, ValueError):
        pass

    args = _parser()
    modele = joblib.load(os.path.join(RACINE, "model.pkl"))
    vectoriseur = joblib.load(os.path.join(RACINE, "vectorizer.pkl"))

    # ---------- 1. Message unique (--text) --------------------------------
    if args.text:
        # Convertit args.expediteur en dict d'authentification si fourni
        auth = None
        if args.spf or args.dkim or args.dmarc:
            auth = {"spf": args.spf or "none", "dkim": args.dkim or "none",
                    "dmarc": args.dmarc or "none"}
        p, verdict_msg, top, raisons = classe(
            args.text, modele, vectoriseur,
            expediteur_brut=args.expediteur or "",
            auth_headers=auth,
        )
        signal = rd.analyser(args.text)
        print(f"Probabilité d'hameçonnage (brute ML) : {p:.0%}")
        print(f"Verdict final               : {verdict_msg}")
        if signal["domaines_suspects"]:
            print("Signal domaine            : " +
                  " | ".join(signal["raisons"]))
        if raisons:
            print("Requalifications          : " + " ; ".join(raisons))
        if args.expediteur:
            conf = rd.signal_confiance(args.expediteur, auth)
            print(f"Confiance expéditeur      : {conf['niveau_confiance']} "
                  f"(domaine={conf['domaine']!r}, whitelist={conf['domaine_whiteliste']}, "
                  f"auth_ok={conf['spf_dkim_dmarc_ok']})")
        if top:
            print("Termes qui font pencher  : " + ", ".join(top))
        return

    # ---------- 2. Lot de messages (--csv) --------------------------------
    if args.csv:
        emails = pd.read_csv(args.csv, encoding="utf-8")
        if "texte" in emails.columns:
            texte_col = emails["texte"]
        else:
            texte_col = emails["sujet"].fillna("") + " " + emails["corps"].fillna("")
        exp_col = emails.get("expediteur", None)
        resultats = []
        for i, texte in enumerate(texte_col):
            exped = str(exp_col.iloc[i]) if exp_col is not None else ""
            auth = None
            p, verdict_msg, _, raisons = classe(
                texte, modele, vectoriseur, expediteur_brut=exped, auth_headers=auth
            )
            signal = rd.analyser(texte)
            if args.sans_hybride:
                verdict_msg = verdict(p)  # ignore les deux requalifications
            resultats.append({
                "probabilite": round(p, 3),
                "verdict": verdict_msg,
                "site_suspect": int(signal["marque"]),
                "raisons_site": "; ".join(signal["raisons"]),
                "raisons_requal": "; ".join(raisons),
            })
        sortie = emails.copy()
        for cle in ("probabilite", "verdict", "site_suspect",
                    "raisons_site", "raisons_requal"):
            sortie[cle] = [r[cle] for r in resultats]
        chemin = args.sortie or os.path.join(
            RACINE, "..", "data", "verdicts.csv")
        sortie.to_csv(chemin, index=False, encoding="utf-8")
        nb_hame = int((sortie["verdict"] == "HAMEÇONNAGE").sum())
        nb_dout = int((sortie["verdict"] == "SUSPECT").sum())
        nb_site = int(sortie["site_suspect"].sum())
        print(f"{len(sortie):,} messages classés : {nb_hame} hameçonnages, "
              f"{nb_dout} suspects → {chemin}")
        print(f"  sous-couche domaine (URL/domaines suspects) : "
              f"{nb_site} message(s) signalé(s)")
        if "label_phishing" in sortie.columns:
            crap = sortie[sortie["label_phishing"] == 1]
            ok = int((crap["verdict"] == "HAMEÇONNAGE").sum() +
                     (crap["verdict"] == "SUSPECT").sum())
            print(f"  Rappel sur le lot (hameçonnages réels signalés) : "
                  f"{ok}/{len(crap)} = {ok / max(1, len(crap)):.0%}")
        return

    # ---------- 3. Saisie interactive (--interactif) -----------------------
    print(f"Saisissez des messages (q pour quitter). "
          f"Seuils recalibrés : SAIN≤{SEUIL_DOUBLE:.2f} ≤SUSPECT≤ {SEUIL_SUR:.2f} ≤HAMEÇONNAGE")
    while True:
        try:
            texte = input("> ")
        except (EOFError, KeyboardInterrupt):
            break
        if texte.strip().lower() == "q":
            break
        if not texte.strip():
            continue
        p, verdict_msg, top, raisons = classe(texte, modele, vectoriseur)
        aff = f"   p={p:.0%}  {verdict_msg}"
        if top:
            aff += f"   ({', '.join(top)})"
        print(aff)
        for r in raisons:
            print(f"     ↳ {r}")


def _parser() -> argparse.Namespace:
    p = argparse.ArgumentParser(description=__doc__.splitlines()[2])
    p.add_argument("--text", default=None, help="Message unique à classer.")
    p.add_argument("--csv", default=None, help="Lot de messages (CSV).")
    p.add_argument("--sortie", default=None,
                   help="Fichier de sortie pour --csv (défaut : data/verdicts.csv).")
    p.add_argument("--interactif", action="store_true",
                   help="Boucle de saisie manuelle.")
    p.add_argument("--sans-hybride", action="store_true",
                   help="Désactive la requalification par signaux domaine/confiance.")
    # Paramètres pour la requalification à la baisse (--text seulement)
    p.add_argument("--expediteur", default=None,
                   help='Ex: "LinkedIn <notifications@linkedin.com>" (pour requalif baisse).')
    p.add_argument("--spf", default=None, help="pass|neutral|fail (headers Gmail).")
    p.add_argument("--dkim", default=None, help="pass|fail|none.")
    p.add_argument("--dmarc", default=None, help="pass|quarantine|none.")
    return p.parse_args()


if __name__ == "__main__":
    main()