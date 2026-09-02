#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
test_detection.py — Régression de la détection sur le lot frais persisté :
l'union Isolation Forest + playbook doit atteindre le score documenté
(26/26), tandis qu'Isolation Forest seul doit rester inférieur — c'est
exactement la limite qui a justifié l'architecture à deux étages.
"""

import os

import joblib
import numpy as np
import pandas as pd

from detect_anomalies import format_log, justifier
from features_db_logs import aligner_sur_modele
from regles_siem import alerte_regles, appliquer_regles

RACINE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DOSSIER_MODEL = os.path.join(RACINE, "ai_modules", "anomaly_detection", "model")
RAPPORT = os.path.join(RACINE, "ai_modules", "anomaly_detection", "data",
                       "anomalies_detectees.csv")

RAISON = "Un lot frais, jamais vu à l'entraînement, doit rester 100 % détecté."


def _metalogs() -> tuple:
    import json
    meta = json.load(open(os.path.join(DOSSIER_MODEL, "colonnes.json"),
                          encoding="utf-8"))
    modele = joblib.load(os.path.join(DOSSIER_MODEL, "isolation_forest.pkl"))
    scaler = joblib.load(os.path.join(DOSSIER_MODEL, "scaler.pkl"))
    return meta, modele, scaler


def _scores() -> tuple:
    logs = pd.read_csv(RAPPORT, encoding="utf-8")
    logs["horodatage"] = pd.to_datetime(logs["horodatage"])
    meta, modele, scaler = _metalogs()
    X = aligner_sur_modele(logs, meta["colonnes"], meta["action"], meta["table"])
    pred_if = modele.decision_function(scaler.transform(X)) >= \
        float(meta["seuil_isolation_forest"])
    motifs = appliquer_regles(logs, meta["regles_siem"])
    pred_regles = alerte_regles(motifs)
    return logs, pred_if, pred_regles


def test_les_metriques_du_lot_frais_sont_celles_documentees():
    logs, pred_if, pred_regles = _scores()
    y = logs["est_anomalie"].to_numpy(dtype=int)
    union = pred_if | pred_regles
    rappel_union = int((union[y == 1]).sum()) / max(1, int(y.sum()))
    precision_union = int((union[y == 1]).sum()) / max(1, int(union.sum()))
    assert int(y.sum()) == 26, RAISON
    assert precision_union == 1.0, RAISON
    assert rappel_union == 1.0, RAISON


def test_isoforest_seul_est_inferieur_prouvant_la_complementarite():
    logs, pred_if, _ = _scores()
    y = logs["est_anomalie"].to_numpy(dtype=int)
    rappel_if = int((pred_if[y == 1]).sum()) / max(1, int(y.sum()))
    assert rappel_if < 1.0
    assert int(pred_if.sum()) == 11   # 11 alertes IF documentées (Phase 2)


def test_aucune_alerte_playbook_sur_l_activite_normale_du_lot():
    logs, _, pred_regles = _scores()
    saines = logs[logs["est_anomalie"] == 0]
    assert int(pred_regles[saines.index].sum()) == 0  # 0 faux positif


def test_justification_francaise_et_lisible():
    ligne = pd.Series({
        "horodatage": pd.to_datetime("2026-04-04 03:15:00"),
        "volume_lignes": 400_000, "action": "SELECT",
        "nb_tentatives": 1, "adresse_ip": "10.20.30.99",
        "table_cible": "documents_secrets",
    })
    motifs = pd.Series({"volume_extreme": True, "tentatives_multiples": False,
                        "ip_externe": False, "catalogue_sensible": False,
                        "action_inattendue": False})
    txt = justifier(ligne, motifs, score=0.0, seuil_if=0.01)
    assert "volume" in txt and "SELECT" in txt and "très anormal" in txt
    assert justifier(ligne, motifs, 0.42, 0.01) == txt  # déterministe


def test_justification_isoforest_quand_aucun_motif():
    ligne = pd.Series({
        "horodatage": pd.to_datetime("2026-04-06 09:00:00"),
        "volume_lignes": 10, "action": "CONNEXION", "nb_tentatives": 1,
        "adresse_ip": "10.0.0.1", "table_cible": "-",
    })
    motifs = pd.Series({m: False for m in
                        ["volume_extreme", "tentatives_multiples", "ip_externe",
                         "catalogue_sensible", "action_inattendue"]})
    txt = justifier(ligne, motifs, score=-0.42, seuil_if=0.01)
    assert "statistiquement inédit" in txt
    assert "0.010" in txt


def test_format_log_console():
    ligne = pd.Series({
        "horodatage": pd.to_datetime("2026-04-06 09:00:00"),
        "utilisateur": "lea.durand@entreprise-demo.fr", "action": "EXPORT",
        "table_cible": "financial_transactions", "volume_lignes": 5_000,
    })
    txt = format_log(ligne)
    assert "lea.durand" in txt and "EXPORT" in txt and "5,000" in txt