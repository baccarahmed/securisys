#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
test_alertes_siem.py — Règles métier du module d'alimentation du journal
RLS (pures, sans base) : filtrage des alertes et calcul de gravité.
"""

import os

import pandas as pd

from alertes_siem import GRAVITE_MOTIF, charger_alertes, gravite

RACINE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RAPPORT = os.path.join(RACINE, "ai_modules", "anomaly_detection", "data",
                       "anomalies_detectees.csv")


def _fake_alertes() -> pd.DataFrame:
    return pd.DataFrame({
        "alerte_ensemble": [1, 1, 0],
        "motif_volume_extreme": [1, 0, 0],
        "motif_catalogue_sensible": [0, 1, 0],
        "motif_action_inattendue": [0, 0, 0],
        "motif_ip_externe": [0, 0, 0],
        "motif_tentatives_multiples": [0, 0, 0],
    })


def test_charger_alertes_ne_garde_que_le_signal():
    alertes = charger_alertes(RAPPORT)
    assert (alertes["alerte_ensemble"] == 1).all()
    assert len(alertes) == 26   # le lot frais signalé par le SOC (Phase 2)
    assert "justification" in alertes.columns


def test_gravite_motif_sensible_est_maximale():
    assert GRAVITE_MOTIF["catalogue_sensible"] == 5
    assert gravite(_fake_alertes(), 1) == 5


def test_gravite_volume_extreme():
    assert gravite(_fake_alertes(), 0) == GRAVITE_MOTIF["volume_extreme"]


def test_gravite_minimale_sans_motif():
    assert gravite(_fake_alertes(), 2) == 1


def test_pose_contexte_convertit_l_id_entier_en_texte():
    # set_config n'accepte que du TEXT : un id résolu (int) ne doit JAMAIS
    # partir tel quel (sinon UndefinedFunction — régression corrigée).
    from alertes_siem import _poser_contexte
    requetes = []

    class FakeCur:
        def execute(self, sql, params):
            requetes.append((sql, params))

    _poser_contexte(FakeCur(), utilisateur_id=4, departement="FINANCES")
    assert requetes[0][1] == ["4"]
    assert requetes[1][1] == ["FINANCES"]
    _poser_contexte(FakeCur(), utilisateur_id=None, departement=None)
    assert requetes[-2][1] == [""]