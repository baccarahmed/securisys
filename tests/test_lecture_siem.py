#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
test_lecture_siem.py — Contrat de LECTURE du journal RLS (parties pures,
sans base) + contrôle réel si la base est disponible.
"""

import os

from lecture_siem import sql_comptes, sql_journal


def test_sql_journal_filtre_par_type_et_borne():
    sql, params = sql_journal("ALERTE_ANOMALIE", 20)
    assert "WHERE s.type_evenement = %s" in sql
    assert params == ["ALERTE_ANOMALIE", 20]
    assert "users" not in sql          # RLS refuse la table à l'observateur
    assert "utilisateur_id" in sql     # l'acteur reste exposé par son id
    assert sql.count("LIMIT %s") == 1


def test_sql_journal_sans_filtre():
    sql, params = sql_journal(None, 5)
    assert "WHERE" not in sql
    assert params == [5]


def test_sql_comptes_agrege_par_type_et_gravite():
    sql = sql_comptes()
    assert "GROUP BY type_evenement, gravite" in sql


def test_reelle_si_base_disponible():
    # Non bloquant : si Docker est éteint, on documente et on sort.
    try:
        import psycopg2  # noqa: F401
    except Exception:                  # pragma: no cover - env sans module
        import pytest
        pytest.skip("psycopg2 absent")
    from alertes_siem import configuration
    from lecture_siem import comptes, interroger_journal
    cfg = configuration()
    try:
        distrib = comptes(cfg)
    except Exception as exc:
        import pytest
        pytest.skip(f"base injoignable → test réel sauté ({exc})")
    assert {"type_evenement", "gravite", "nombre"} <= set(distrib.columns)
    alerte_anomalie = distrib[
        distrib["type_evenement"] == "ALERTE_ANOMALIE"]
    assert len(alerte_anomalie) >= 1
    assert int(alerte_anomalie["nombre"].sum()) >= 26   # seed + bouclage SIEM
    journal = interroger_journal(cfg, limite=5)
    assert not journal.empty
    assert set(journal.columns) == {"horodatage", "type_evenement",
                                    "gravite", "utilisateur_id",
                                    "utilisateur", "description"}