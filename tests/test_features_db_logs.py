#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
test_features_db_logs.py — L'ingénierie de caractéristiques doit être
reproductible et ALIGNÉE sur le modèle (mêmes colonnes, même ordre).
"""

import numpy as np
import pandas as pd

from features_db_logs import SENSIBILITE_TABLE, aligner_sur_modele, \
    construire_dataframe, construire_matrice


def _logs() -> pd.DataFrame:
    return pd.DataFrame({
        "horodatage": ["2026-04-03 09:00:00", "2026-04-04 03:15:00"],
        "action": ["SELECT", "EXPORT"],
        "table_cible": ["financial_transactions", "documents_secrets"],
        "volume_lignes": [10.0, 20_000],
        "octets": [1_000, 9_000_000],
        "nb_tentatives": [1, 1],
        "ip_interne": [1, 0],
    })


def test_colonnes_attenduess():
    df = construire_dataframe(_logs())
    for c in ["heure", "est_weekend", "dans_horaires", "volume_log",
              "octets_log", "nb_tentatives_log", "ip_externe",
              "sensibilite_table", "action_EXPORT", "action_SELECT",
              "table_documents_secrets", "table_financial_transactions"]:
        assert c in df.columns, f"colonne {c} absente"


def test_sensibilite_du_catalogue():
    logs = _logs()
    df = construire_dataframe(logs)
    # registre des biens sensibles : documents_secrets = 5/5
    assert SENSIBILITE_TABLE["documents_secrets"] == 5
    assert float(df["sensibilite_table"].iloc[0]) == SENSIBILITE_TABLE[
        "financial_transactions"]
    assert float(df["sensibilite_table"].iloc[1]) == 5.0


def test_ip_externe_et_horaire():
    df = construire_dataframe(_logs())
    assert float(df["ip_externe"].iloc[0]) == 0.0   # 10/8 = interne
    assert float(df["ip_externe"].iloc[1]) == 1.0   # IP externe marquée
    assert float(df["heure"].iloc[0]) == 9.0
    assert float(df["dans_horaires"].iloc[1]) == 0.0  # 3 h du matin


def test_encodage_indiciel_exclusif():
    df = construire_dataframe(_logs())
    cols_action = [c for c in df.columns if c.startswith("action_")]
    assert (df[cols_action].sum(axis=1) == 1.0).all()


def test_alignement_sur_modele_tolere_une_action_inconnue():
    logs = _logs()
    # Référence SIMULÉE : modèle entraîné sur LOGIN (jamais vu ici).
    df = construire_matrice(logs)[0]
    reference = list(construire_dataframe(logs).columns)
    reference.remove("action_EXPORT")
    reference.append("action_LOGIN")
    reference = sorted(reference)
    X = aligner_sur_modele(logs, reference, ["SELECT", "LOGIN"], [])
    assert X.shape[1] == len(reference)
    col_login = reference.index("action_LOGIN")
    assert (X[:, col_login] == 0).all()      # colonne inédite → 0
    assert X.dtype.kind == "f"


def test_construire_matrice_retourne_noms():
    X, noms = construire_matrice(_logs())
    assert X.ndim == 2 and len(noms) == X.shape[1]
    assert np.isfinite(X).all()