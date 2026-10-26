#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
reintegration_feedback_active_learning.py  —  Active Learning
=================================================================

Réintègre les signalements utilisateurs (user_feedback.csv) dans le
corpus d'entraînement (emails_2026.csv) et propose un plan de
ré-entraînement du classifieur anti-phishing.

Usage (standalone) :
    python reintegration_feedback_active_learning.py                # simulation
    python reintegration_feedback_active_learning.py --appliquer    # écrit dans emails_2026.csv

Logique de mapping verdict → label_phishing binaire :
    SAIN          → label 0
    SUSPECT       → ignoré (pas assez de certitude pour labéliser)
    HAMEÇONNAGE   → label 1

Stratégie anti-overfitting :
  • Doublons (texte_email identique dans corpus) → ignorés (dédoublonnage).
  • Les feedback SUSPECT ne sont JAMAIS injectés (incertitude).
  • Minimum 50 signalements avant réintégration (recommandation métier).
"""

from __future__ import annotations

import argparse
import hashlib
import os
import sys
from pathlib import Path

import pandas as pd

RACINE = Path(__file__).resolve().parent
CHEMIN_FEEDBACK = RACINE / "email_security" / "data" / "user_feedback.csv"
CHEMIN_CORPUS = RACINE / "email_security" / "data" / "emails_2026.csv"
BACKUP_CORPUS = RACINE / "email_security" / "data" / "emails_2026.avant_feedback.csv"

SEUIL_NB_SIGNAUX_MIN_RECOMMANDES = 50


def _hash_normalise(texte: str) -> str:
    """SHA-256 du texte normalisé (espaces + minuscule)."""
    norm = " ".join(str(texte).lower().split())
    return hashlib.sha256(norm.encode("utf-8")).hexdigest()


def charger_et_analyser() -> pd.DataFrame:
    if not CHEMIN_FEEDBACK.exists():
        print("[i] Aucun fichier user_feedback.csv — aucun signalement en attente.")
        return pd.DataFrame()

    fb = pd.read_csv(CHEMIN_FEEDBACK, encoding="utf-8")
    total = len(fb)
    print(f"\n=== FILE D'ACTIVE LEARNING : {total} signalement(s) ===")

    if total == 0:
        return fb

    # Statut de chaque feedback
    vc = fb["verdict_corrige_par_utilisateur"].astype(str).value_counts()
    for v, n in vc.items():
        print(f"   · {v:<15}: {n}")

    # Prioritaires (FP hautes probas / FN basses probas)
    if {"probabilite_modele", "verdict_predit_par_modele"}.issubset(fb.columns):
        fp_prio = (
            (fb["verdict_predit_par_modele"] == "HAMEÇONNAGE")
            & (fb["verdict_corrige_par_utilisateur"] == "SAIN")
            & (fb["probabilite_modele"] >= 0.70)
        )
        fn_prio = (
            (fb["verdict_predit_par_modele"].isin(["SAIN", "SUSPECT"]))
            & (fb["verdict_corrige_par_utilisateur"] == "HAMEÇONNAGE")
            & (fb["probabilite_modele"] <= 0.30)
        )
        prio = int((fp_prio | fn_prio).sum())
        print(f"\n   → Signalements PRIORITAIRES (hors zone grise) : {prio}")

    return fb


def filtrer_pour_reinjection(fb: pd.DataFrame, corpus: pd.DataFrame) -> pd.DataFrame:
    """Applique toutes les règles de sécurité avant réintégration."""
    if fb.empty:
        return pd.DataFrame()

    # 1. Mapping verdict_corrige → label binaire
    mapping = {"SAIN": 0, "HAMEÇONNAGE": 1}
    eligibles = fb[fb["verdict_corrige_par_utilisateur"].isin(mapping.keys())].copy()
    eligibles["label_phishing"] = (
        eligibles["verdict_corrige_par_utilisateur"].map(mapping).astype(int)
    )
    print(f"\n[1/4] Éligibles (SAIN / HAMEÇONNAGE uniquement) : {len(eligibles)} / {len(fb)}")
    print(f"      SAIN → 0 : {int((eligibles['label_phishing']==0).sum())}")
    print(f"      HAM  → 1 : {int((eligibles['label_phishing']==1).sum())}")

    # 2. Vérifier présence texte_email + sujet
    eligibles = eligibles[
        eligibles["texte_email"].astype(str).str.strip().ne("")
    ]
    print(f"[2/4] Après suppression emails vides : {len(eligibles)}")

    # 3. Dédoublonnage interne dans feedback
    if "hash_email" in eligibles.columns:
        hashs = eligibles["hash_email"].fillna("").astype(str)
    else:
        hashs = eligibles["texte_email"].apply(_hash_normalise)
    eligibles["_hash"] = hashs
    avant = len(eligibles)
    eligibles = eligibles.drop_duplicates(subset="_hash", keep="last")
    print(f"[3/4] Dédoublonnage dans feedback : {avant} → {len(eligibles)}  (-{avant-len(eligibles)})")

    # 4. Dédoublonnage vs corpus existant
    if not corpus.empty and "texte" in corpus.columns:
        corpus_hashes = set(corpus["texte"].apply(_hash_normalise))
        avant = len(eligibles)
        eligibles = eligibles[~eligibles["_hash"].isin(corpus_hashes)]
        print(f"[4/4] Dédoublonnage vs corpus historique : {avant} → {len(eligibles)}  (-{avant-len(eligibles)})")

    return eligibles.drop(columns="_hash", errors="ignore")


def construire_lignes_corpus(eligibles: pd.DataFrame) -> pd.DataFrame:
    """Convertit les feedback éligibles en lignes compatibles emails_2026.csv."""
    lignes = []
    for _, row in eligibles.iterrows():
        sujet = str(row.get("sujet", "") or "")
        texte_email = str(row.get("texte_email", "") or "")
        # Format attendu dans emails_2026.csv : sujet + SEP + corps
        if "SEP" not in texte_email and sujet:
            texte_complet = f"{sujet} SEP {texte_email}"
        else:
            texte_complet = texte_email
        lignes.append({
            "id": None,  # sera recalculé à la fin
            "sujet": sujet,
            "expediteur": str(row.get("expediteur", "") or "")[:255],
            "destinataire": "",
            "date_envoi": str(row.get("horodatage_iso", "") or "")[:30],
            "texte": texte_complet,
            "label_phishing": int(row["label_phishing"]),
            "source": "active_learning_user_feedback",
            "id_feedback_origine": int(row.get("id", 0)),
        })
    return pd.DataFrame(lignes)


def appliquer_reinjection(corpus: pd.DataFrame, nouvelles: pd.DataFrame) -> pd.DataFrame:
    if nouvelles.empty:
        return corpus

    # Backup
    try:
        corpus.to_csv(BACKUP_CORPUS, index=False, encoding="utf-8")
        print(f"\n💾 Backup corpus créé : {BACKUP_CORPUS.name}")
    except Exception as exc:
        print(f"⚠️  Impossible de créer le backup : {exc}")

    # Re-index ID si colonne id existe
    if "id" in corpus.columns:
        dernier_id = int(pd.to_numeric(corpus["id"], errors="coerce").max() or 0)
        nouvelles["id"] = range(dernier_id + 1, dernier_id + 1 + len(nouvelles))
    else:
        nouvelles = nouvelles.drop(columns=["id"], errors="ignore")

    # Ne conserver que les colonnes existantes dans le corpus + ajouter source si pas
    cols_existantes = list(corpus.columns)
    for c in ["source", "id_feedback_origine"]:
        if c not in cols_existantes:
            cols_existantes.append(c)
            corpus[c] = ""

    fusion = pd.concat([corpus, nouvelles[cols_existantes]],
                       axis=0, ignore_index=True)
    return fusion


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[2])
    parser.add_argument("--appliquer", action="store_true",
                        help="Appliquer la réintégration (sinon simulation seule)")
    parser.add_argument("--forcer", action="store_true",
                        help=f"Passer outre le seuil recommandé de {SEUIL_NB_SIGNAUX_MIN_RECOMMANDES}")
    args = parser.parse_args()

    try:
        sys.stdout.reconfigure(encoding="utf-8")
    except Exception:
        pass

    print("""
╔══════════════════════════════════════════════════════════════════════╗
║  RÉINTÉGRATION ACTIVE LEARNING  →  CORPUS ANTI-PHISHING             ║
╚══════════════════════════════════════════════════════════════════════╝""")

    fb = charger_et_analyser()
    if CHEMIN_CORPUS.exists():
        corpus = pd.read_csv(CHEMIN_CORPUS, encoding="utf-8")
    else:
        print(f"\n❌ Corpus introuvable : {CHEMIN_CORPUS}")
        sys.exit(1)

    print(f"\nCorpus existant : {len(corpus)} lignes "
          f"({int((corpus['label_phishing']==0).sum())} SAIN / "
          f"{int((corpus['label_phishing']==1).sum())} PHISH)")

    eligibles = filtrer_pour_reinjection(fb, corpus)
    lignes = construire_lignes_corpus(eligibles)

    print(f"\n{'='*60}")
    if lignes.empty:
        print("Aucune nouvelle donnée à injecter (tous dédupliqués / SUSPECT).")
        return
    print(f"NOUVELLES LIGNES À INTÉGRER : {len(lignes)}")
    print(f"  · SAIN  = {int((lignes['label_phishing']==0).sum())}")
    print(f"  · PHISH = {int((lignes['label_phishing']==1).sum())}")

    if len(fb) < SEUIL_NB_SIGNAUX_MIN_RECOMMANDES and not args.forcer:
        print(f"""
┌─────────────────────────────────────────────────────────────────────┐
│ ⚠️  RECOMMANDATION MÉTIER                                          │
│   Seulement {len(fb)}/{SEUIL_NB_SIGNAUX_MIN_RECOMMANDES}                          │
│   signalements : ré-entraînement PRÉMATURÉ = risque d'overfitting. │
│   Utilisez --forcer si vous voulez tout de même réintégrer.        │
└─────────────────────────────────────────────────────────────────────┘""")
    else:
        if args.appliquer:
            nouveau = appliquer_reinjection(corpus, lignes)
            nouveau.to_csv(CHEMIN_CORPUS, index=False, encoding="utf-8")
            print(f"\n✅ Écriture OK : {CHEMIN_CORPUS}")
            print(f"   Taille : {len(corpus)} → {len(nouveau)} lignes")
            sains = int((nouveau['label_phishing'] == 0).sum())
            phish = int((nouveau['label_phishing'] == 1).sum())
            print(f"   {sains} SAIN / {phish} PHISH  "
                  f"(taux phishing = {phish/max(1,len(nouveau)):.1%})")
            print(f"\n👉 Prochaine étape : relancer l'entraînement :")
            print("   python -m email_security.phishing_classifier.train_model")
        else:
            print(f"""
═══════════════════════════════════════════════════════════════════
  MODE SIMULATION : rien n'a été écrit.
  Pour valider et appliquer la réintégration :
      python {Path(__file__).name} --appliquer
═══════════════════════════════════════════════════════════════════""")


if __name__ == "__main__":
    main()
