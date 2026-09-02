#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
test_combiner_playbooks.py — Fusion STRICTE des playbooks multi-fenêtres
(combiner_playbooks.py) + non-régression sur le lot frais réel.
"""

import os

import pandas as pd

from combiner_playbooks import combiner_playbooks, fenetres_reference
from regles_siem import alerte_regles, appliquer_regles, calculer_regles

RACINE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DONNEES = os.path.join(RACINE, "ai_modules", "anomaly_detection", "data")
LOGS = os.path.join(DONNEES, "logs_acces_db.csv")
LOT = os.path.join(DONNEES, "anomalies_detectees.csv")


def _playbook(actions, volumes, catalogues):
    return {
        "med_volume_par_action": volumes,
        "mad_volume_par_action": {a: 0.1 for a in volumes},
        "seuil_z_volume": 5.0,
        "seuil_tentatives": 5,
        "actions_reference": sorted(actions),
        "catalogues_sensibles": sorted(catalogues),
    }


def test_volume_fusion_stricte_minimum():
    a = _playbook(["SELECT"], {"SELECT": 10.0}, ["x"])
    b = _playbook(["SELECT"], {"SELECT": 2.0}, ["x"])
    fusion = combiner_playbooks([a, b])
    assert fusion["med_volume_par_action"]["SELECT"] == 2.0      # le + sévère
    assert fusion["mad_volume_par_action"]["SELECT"] == 0.1


def test_actions_reference_intersection():
    a = _playbook(["SELECT", "EXPORT"], {"SELECT": 1.0}, [])
    b = _playbook(["SELECT", "INSERT"], {"SELECT": 1.0}, [])
    assert combiner_playbooks([a, b])["actions_reference"] == ["SELECT"]


def test_catalogues_union():
    a = _playbook(["SELECT"], {"SELECT": 1.0}, ["documents_secrets"])
    b = _playbook(["SELECT"], {"SELECT": 1.0}, ["financial_transactions"])
    assert combiner_playbooks([a, b])["catalogues_sensibles"] == \
        ["documents_secrets", "financial_transactions"]


def test_fenetres_reference_decoupe_par_horizon():
    serie = pd.DataFrame({
        "horodatage": pd.date_range("2026-04-01", periods=30, freq="D"),
        "action": "SELECT",
        "volume_lignes": 10,
    })
    fenetres = fenetres_reference(serie, [7, 30])
    nb_jours = [(n, len(f)) for n, f in fenetres]
    assert nb_jours == [(7, 7), (30, 30)]


def test_erreur_sans_fenetre_exploitable():
    import pytest
    serie = pd.DataFrame({"horodatage": pd.Series([], dtype="datetime64[ns]")})
    with pytest.raises(ValueError):
        fenetres_reference(serie, [7])


def test_playbook_multifenetre_attrape_toutes_les_attaques_injectees():
    # Non-régression : deux fenêtres arbitraires (première/seconde moitié
    # de la chronique saine) fusionnées au sens strict doivent continuer
    # de signaler CHAQUE attaque injectée du lot frais (récall 100 %).
    logs = pd.read_csv(LOGS, encoding="utf-8")
    sains = logs[logs["est_anomalie"] == 0]
    milie = len(sains) // 2
    fenetre_a = sains.iloc[:milie]
    fenetre_b = sains.iloc[milie:]
    regles = combiner_playbooks([calculer_regles(fenetre_a),
                                 calculer_regles(fenetre_b)])

    lot = pd.read_csv(LOT, encoding="utf-8")
    injectees = lot[lot["est_anomalie"] == 1]
    motifs = appliquer_regles(lot, regles)
    attrapees = int((alerte_regles(motifs.loc[injectees.index])).sum())
    assert attrapees == len(injectees)