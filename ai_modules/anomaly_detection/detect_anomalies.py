#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
detect_anomalies.py — Détection temps réel sur un lot d'événements frais
========================================================================
Plateforme de sécurisation d'entreprise — Prototype
Phase 2, Étape 6.

Consomme les artefacts produits par « train_isolation_forest.py »
(model/isolation_forest.pkl, scaler.pkl, colonnes.json) et porte un
verdict EXPLIQUABLE sur chaque événement d'un lot :
  - « Isolation Forest » : score de singularité statistique ;
  - « playbook SIEM »    : motifs déterministes (volume extrême, force
    brute, IP externe, catalogue sensible, action inattendue) ;
  - « ensemble »         : union des deux étages (astuce SOC éprouvée).

Rôle pédagogique : montrer une détection CONCRÈTE, sur des événements
que le modèle n'a jamais vus, assortie d'une justification lisible. Si
rien n'est fourni (--data absent), le script génère lui-même un nouveau
lot de 21 jours via simulate_db_logs.generer_logs (graine différente =
attaque inédite) : c'est le scénario « vous surveillez une semaine qui
n'est pas celle d'entraînement ».

USAGE :
  python detect_anomalies.py                  # lot frais auto-généré
  python detect_anomalies.py --data mon.csv   # analyse de mon propre lot
"""

from __future__ import annotations

import argparse
import json
import os
import sys

import joblib
import numpy as np
import pandas as pd

from features_db_logs import aligner_sur_modele
from regles_siem import alerte_regles, appliquer_regles
from simulate_db_logs import generer_logs

RACINE = os.path.dirname(os.path.abspath(__file__))
REPERTOIRE_MODELE = os.path.join(RACINE, "model")
SORTIE_DEFAUT = os.path.join(RACINE, "data", "anomalies_detectees.csv")


def justifier(ligne: pd.Series, motifs: pd.Series, score: float,
              seuil_if: float) -> str:
    """
    Traduit les signaux (statistiques + playbook) en phrase française.
    Les motifs de la colonne « stimuli » sont prioritaires : ils sont
    issus du playbook ; sinon c'est l'Isolation Forest qui s'exprime.
    """
    contexte = []
    if ligne["horodatage"].hour < 6:
        contexte.append("de nuit")
    if ligne["horodatage"].weekday() >= 5:
        contexte.append("un week-end")
    prefixe = (" " + " ".join(contexte) if contexte else "")

    phrases = []
    if motifs.get("volume_extreme", False):
        phrases.append(f"volume ⟨{ligne['volume_lignes']:,}⟩ lignes pour "
                       f"une action {ligne['action']} — très anormal pour elle")
    if motifs.get("tentatives_multiples", False):
        phrases.append(f"{int(ligne['nb_tentatives'])} tentatives de connexion "
                       f"(profil force brute)")
    if motifs.get("ip_externe", False):
        phrases.append(f"adresse IP hors réseau interne : {ligne['adresse_ip']}")
    if motifs.get("catalogue_sensible", False):
        phrases.append(f"accès au catalogue classifié {ligne['table_cible']} "
                       f"(classification SECRETE)")
    if motifs.get("action_inattendue", False):
        phrases.append(f"action {ligne['action']} jamais observée sur la fenêtre "
                       f"saine de référence")
    if not phrases:
        phrases.append("comportement statistiquement inédit (Isolation Forest : "
                       f"score {score:.3f} > seuil {seuil_if:.3f})")

    cause = " | ".join(phrases)
    return f"{prefixe.strip()} → {cause}" if prefixe else cause


def format_log(ligne: pd.Series) -> str:
    """Compressage lisible d'un événement pour l'affichage console."""
    return (f"{ligne['horodatage']:%d/%m %H:%M}  "
            f"{str(ligne['utilisateur']).split('@')[0]:<14} "
            f"{ligne['action']:<9} {ligne['table_cible']:<24} "
            f"vol={int(ligne['volume_lignes']):>8,}")


def main() -> None:
    try:
        sys.stdout.reconfigure(encoding="utf-8")
        sys.stderr.reconfigure(encoding="utf-8")
    except (AttributeError, ValueError):
        pass

    args = _parser()

    # ---------- 1. Le lot d'événements à examiner -----------------------
    if args.data:
        logs = pd.read_csv(args.data, encoding="utf-8")
    else:
        # Scénario « veille en continu » : on tire un nouveau lot de
        # 21 jours, avec une graine inédite → les attaques sont neuves.
        print("(Aucun fichier fourni → génération d'un lot frais de 21 jours)")
        seed_batch = args.seed or 777
        logs = generer_logs(jours=args.jours, nb_anomalies=args.anomalies,
                            seed=seed_batch)
        os.makedirs(os.path.dirname(args.sortie or SORTIE_DEFAUT), exist_ok=True)
        logs.to_csv(args.sortie or SORTIE_DEFAUT.replace("anomalies_detectees",
                                                         "lot_nouveau"),
                    index=False, encoding="utf-8")
    logs["horodatage"] = pd.to_datetime(logs["horodatage"])
    print(f"Lot examiné : {len(logs):,} événements "
          f"({logs['horodatage'].min():%d/%m} → {logs['horodatage'].max():%d/%m})")

    # ---------- 2. Chargement des artefacts du modèle --------------------
    meta = json.load(open(os.path.join(REPERTOIRE_MODELE, "colonnes.json"),
                          encoding="utf-8"))
    modele = joblib.load(os.path.join(REPERTOIRE_MODELE, "isolation_forest.pkl"))
    normalisateur = joblib.load(os.path.join(REPERTOIRE_MODELE, "scaler.pkl"))
    seuil_if = float(meta["seuil_isolation_forest"])
    regles = meta["regles_siem"]

    # ---------- 3. Scores des deux étages --------------------------------
    X = aligner_sur_modele(logs, meta["colonnes"], meta["action"], meta["table"])
    scores = modele.decision_function(normalisateur.transform(X))
    pred_if = scores >= seuil_if
    pred_if = pred_if.astype(bool)
    motifs = appliquer_regles(logs, regles)
    pred_regles = alerte_regles(motifs)

    logs["score_isolation_forest"] = scores
    logs["detection_isolation_forest"] = pred_if.astype(int)
    for nom in motifs.columns:
        logs[f"motif_{nom}"] = motifs[nom].astype(int)
    logs["alerte_ensemble"] = (pred_if | pred_regles).astype(int)

    # ---------- 4. Justification humaine et rapport ----------------------
    logs["justification"] = [
        justifier(ligne, motifs.iloc[i], float(scores[i]), seuil_if)
        for i, (_, ligne) in enumerate(logs.iterrows())
    ]

    print(f"IsoForest            : {int(pred_if.sum())} alertes")
    print(f"Playbook SIEM        : {int(pred_regles.sum())} alertes "
          f"({motifs.sum(axis=0).to_dict()})")
    print(f"ENSEMBLE (union)     : {int((pred_if | pred_regles).sum())} alertes")

    # Vérité terrain présente ? → métriques objectives sur le lot.
    if "est_anomalie" in logs.columns:
        y = logs["est_anomalie"].to_numpy(dtype=int)
        for nom, pred in [("Isolation Forest", pred_if), ("Playbook SIEM",
                                                          pred_regles),
                          ("ENSEMBLE", pred_if | pred_regles)]:
            vp = int((pred[y == 1]).sum())
            prec = vp / max(1, int(pred.sum()))
            rapp = vp / max(1, int(y.sum()))
            print(f"  {nom:<16}: précision {prec:.0%}  rappel {rapp:.0%}  "
                  f"({vp}/{int(y.sum())} anomalies trouvées)")

    # ---------- 5. Affichage des alertes les plus actives ----------------
    a_alerte = logs[logs["alerte_ensemble"] == 1]
    a_alerte = a_alerte.sort_values("score_isolation_forest", ascending=False)
    print(f"\nAlertes détaillées ({len(a_alerte)}) — par singularité croissante :")
    for _, ligne in a_alerte.head(args.top).iterrows():
        marqueur = "⚠️ "
        print(f"  {marqueur}{format_log(ligne)}")
        print(f"        {ligne['justification']}")

    # ---------- 6. Persistance du rapport ---------------------------------
    if args.sortie:
        os.makedirs(os.path.dirname(args.sortie), exist_ok=True)
        logs.to_csv(args.sortie, index=False, encoding="utf-8")
        print(f"\nRapport complet écrit : {args.sortie}")


def _parser() -> argparse.Namespace:
    p = argparse.ArgumentParser(description=__doc__.splitlines()[2])
    p.add_argument("--data", default=None,
                   help="CSV du lot à examiner (sinon : lot frais généré).")
    p.add_argument("--jours", type=int, default=21,
                   help="Taille du lot généré (si --data absent).")
    p.add_argument("--anomalies", type=int, default=26,
                   help="Nombre d'attaques injectées dans le lot généré.")
    p.add_argument("--seed", type=int, default=None,
                   help="Graine du lot généré (inédite par défaut).")
    p.add_argument("--top", type=int, default=12,
                   help="Nombre d'alertes à détailler en console (défaut : 12).")
    p.add_argument("--sortie", default=None,
                   help="CSV de sortie (défaut : data/anomalies_detectees.csv).")
    return p.parse_args()


if __name__ == "__main__":
    main()