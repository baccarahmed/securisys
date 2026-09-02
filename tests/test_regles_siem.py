#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
test_regles_siem.py — Le playbook SIEM doit être déterministe, appris
sur une fenêtre saine, et réagir aux SIX signaux sans faux positif.
"""

import numpy as np
import pandas as pd

from regles_siem import alerte_regles, appliquer_regles, calculer_regles


def _baseline() -> pd.DataFrame:
    # Fenêtre saine : SELECT ~10 lignes, jamais d'IP externe,
    # jamais de catalogue classifié, actions connues uniquement.
    return pd.DataFrame({
        "action": ["SELECT"] * 4 + ["EXPORT"] * 4,
        "volume_lignes": [10, 12, 11, 9, 20, 21, 19, 22],
        "nb_tentatives": [1, 1, 1, 1, 1, 1, 1, 1],
        "ip_interne": [1] * 8,
        "table_cible": ["financial_transactions"] * 8,
    })


def test_apprentissage_extrait_les_bons_seuils():
    r = calculer_regles(_baseline())
    assert r["seuil_z_volume"] == 5.0
    assert r["seuil_tentatives"] == 5
    assert r["actions_reference"] == ["EXPORT", "SELECT"]
    assert "documents_secrets" in r["catalogues_sensibles"]


def test_activite_normale_du_playbook_sans_faux_positif():
    r = calculer_regles(_baseline())
    motifs = appliquer_regles(_baseline(), r)
    assert not alerte_regles(motifs).any()


def test_volume_extreme_est_signe():
    r = calculer_regles(_baseline())
    ligne = _baseline().head(1).copy()
    ligne["volume_lignes"] = [200_000]
    motifs = appliquer_regles(ligne, r)
    assert bool(motifs["volume_extreme"].iloc[0])
    assert not motifs[["ip_externe", "catalogue_sensible",
                       "action_inattendue"]].any(axis=1).iloc[0]


def test_ip_externe_force_brute_catalogue_sensible():
    r = calculer_regles(_baseline())
    ligne = pd.DataFrame({
        "action": ["SELECT"],
        "volume_lignes": [11],
        "nb_tentatives": [7],
        "ip_interne": [0],
        "table_cible": ["documents_secrets"],
    })
    motifs = appliquer_regles(ligne, r)
    assert bool(motifs["ip_externe"].iloc[0])
    assert bool(motifs["tentatives_multiples"].iloc[0])
    assert bool(motifs["catalogue_sensible"].iloc[0])


def test_action_inattendue_sur_la_fenetre_saine():
    r = calculer_regles(_baseline())
    ligne = _baseline().head(1).copy()
    ligne["action"] = ["DUMP_ANNUAIRE"]
    motifs = appliquer_regles(ligne, r)
    assert bool(motifs["action_inattendue"].iloc[0])


def test_union_alerte_regles():
    r = calculer_regles(_baseline())
    bons = appliquer_regles(_baseline(), r)
    mauvais = appliquer_regles(
        pd.DataFrame({"action": ["SELECT"], "volume_lignes": [99],
                      "nb_tentatives": [1], "ip_interne": [1],
                      "table_cible": [None]}), r)
    assert not alerte_regles(bons).any()
    assert alerte_regles(mauvais).all()


def test_pas_de_division_par_zero_sur_volume_constante():
    # MAD nul → repli à 0.05 documenté : aucun crash.
    plate = pd.DataFrame({
        "action": ["SELECT"] * 5,
        "volume_lignes": [10] * 5,
        "nb_tentatives": [1] * 5,
        "ip_interne": [1] * 5,
        "table_cible": ["security_events"] * 5,
    })
    r = calculer_regles(plate)
    motifs = appliquer_regles(plate, r)
    assert np.isfinite(motifs.to_numpy()).all()