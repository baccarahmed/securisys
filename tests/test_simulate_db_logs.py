#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
test_simulate_db_logs.py — Le simulateur doit être reproductible (graine),
déterministe, et injecter EXACTEMENT le nombre d'anomalies demandées
sans doublon d'horodatage (régression du bug « deux anomalies à la même
seconde » corrigé en Phase 2).
"""

import os
import sys

import pandas as pd

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                "..", "ai_modules", "anomaly_detection"))
from simulate_db_logs import generer_logs

COLONNES_OBLIGATOIRES = ["horodatage", "utilisateur", "departement", "action",
                         "table_cible", "volume_lignes", "octets",
                         "adresse_ip", "ip_interne", "nb_tentatives",
                         "est_anomalie"]


def test_reproductible_meme_graine():
    a = generer_logs(jours=45, nb_anomalies=6, seed=11)
    b = generer_logs(jours=45, nb_anomalies=6, seed=11)
    pd.testing.assert_frame_equal(a, b)


def test_graine_differente_change_donnees():
    a = generer_logs(jours=45, nb_anomalies=6, seed=11)
    b = generer_logs(jours=45, nb_anomalies=6, seed=12)
    assert not a["horodatage"].equals(b["horodatage"])


def test_nombre_exact_d_anomalies():
    nb = 6
    logs = generer_logs(jours=45, nb_anomalies=nb, seed=11)
    assert int(logs["est_anomalie"].sum()) == nb


def test_axes_complets():
    logs = generer_logs(jours=45, nb_anomalies=6, seed=11)
    for c in COLONNES_OBLIGATOIRES:
        assert c in logs.columns, f"colonne {c} absente"
    # Régression du bug Phase 2 : AUCUN doublon exact (deux événements
    # identiques à la même seconde / même acteur / même action).
    sous_ensemble = ["horodatage", "utilisateur", "action", "table_cible"]
    assert not logs.duplicated(subset=sous_ensemble).any()


def test_etendu_90_jours():
    logs = generer_logs(jours=90, nb_anomalies=18, seed=42)
    # Reproduit la chronique de référence du prototype (4 645 événements).
    assert len(logs) == 4645
    assert int(logs["est_anomalie"].sum()) == 18