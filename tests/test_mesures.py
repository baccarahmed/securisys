#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
test_mesures.py — Calculs purs du tableau de bord (C1)
=======================================================
Vérifie les mesures extraites du dashboard (dashboard/mesures.py),
déterministes et indépendantes de Streamlit.
"""

import pandas as pd

from mesures import (nb_alertes_lot, nb_attaques_reelles,
                     nb_hameconnages_detectes, nb_isolations, nb_playbook,
                     rappel)


def _lot():
    return pd.DataFrame({
        "alerte_ensemble": [1, 1, 1, 0, 0],
        "detection_isolation_forest": [1, 1, 0, 0, 0],
        "motif_volume_extreme": [1, 0, 0, 0, 0],
        "motif_ip_externe": [0, 1, 0, 0, 0],
        "motif_catalogue_sensible": [0, 0, 0, 0, 0],
        "motif_tentatives_multiples": [0, 0, 0, 0, 0],
        "motif_action_inattendue": [0, 0, 1, 0, 0],
    })


def _verdicts():
    return pd.DataFrame({
        "verdict": ["HAMEÇONNAGE", "HAMEÇONNAGE", "SAIN", "HAMEÇONNAGE"],
        "label_phishing": [1, 1, 0, 1],
    })


def test_nb_alertes_lot():
    assert nb_alertes_lot(_lot()) == 3
    assert nb_alertes_lot(None) == 0
    assert nb_alertes_lot(pd.DataFrame()) == 0


def test_nb_isolations():
    assert nb_isolations(_lot()) == 2


def test_nb_playbook_union_des_motifs():
    # Les lignes 0,1,2 ont chacune au moins un motif → 3 (union, pas somme).
    assert nb_playbook(_lot()) == 3


def test_hameconnages_detectes():
    assert nb_hameconnages_detectes(_verdicts()) == 3


def test_attaques_reelles():
    assert nb_attaques_reelles(_verdicts()) == 3


def test_rappel():
    assert rappel(_verdicts()) == 3 / 3
    # Aucune attaque réelle → rappel 0 (pas de division par zéro).
    assert rappel(pd.DataFrame({"verdict": ["SAIN"], "label_phishing": [0]})) == 0.0
