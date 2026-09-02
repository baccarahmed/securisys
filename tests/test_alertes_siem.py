#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
test_alertes_siem.py — Règles métier du module d'alimentation du journal
RLS (pures, sans base) : filtrage des alertes et calcul de gravité.
"""

import os

import pandas as pd

from alertes_siem import (GRAVITE_MOTIF, PREMIER_PRECEDENT, _empreinte,
                          charger_alertes, gravite)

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


def test_empreinte_deterministe():
    import datetime as dt
    d = dt.datetime(2026, 4, 1, 10, 0, tzinfo=dt.timezone.utc)
    h1 = _empreinte(PREMIER_PRECEDENT, d, "desc", 3, 7, "ALERTE_ANOMALIE")
    h2 = _empreinte(PREMIER_PRECEDENT, d, "desc", 3, 7, "ALERTE_ANOMALIE")
    assert h1 == h2
    assert len(h1) == 64   # SHA-256 hexadécimal


def test_empreinte_change_si_altere():
    import datetime as dt
    d = dt.datetime(2026, 4, 1, 10, 0, tzinfo=dt.timezone.utc)
    h_orig = _empreinte(PREMIER_PRECEDENT, d, "desc originale", 3, 7,
                        "ALERTE_ANOMALIE")
    h_modif = _empreinte(PREMIER_PRECEDENT, d, "desc ALTERÉE", 3, 7,
                         "ALERTE_ANOMALIE")
    assert h_orig != h_modif


def test_empreinte_chaine_present_precedent():
    import datetime as dt
    d = dt.datetime(2026, 4, 1, 10, 0, tzinfo=dt.timezone.utc)
    h1 = _empreinte(PREMIER_PRECEDENT, d, "a", 1, None, "ALERTE_ANOMALIE")
    h2 = _empreinte(h1, d, "b", 2, 3, "ALERTE_ANOMALIE")
    h3 = _empreinte(h2, d, "c", 4, 5, "ALERTE_ANOMALIE")
    # Chaque hash dépend de TOUT le passé : les trois sont distincts
    assert len({h1, h2, h3}) == 3
    # Modifier l'antécédent invalide la suite
    h2_pirate = _empreinte(PREMIER_PRECEDENT, d, "b", 2, 3,
                           "ALERTE_ANOMALIE")
    assert h2_pirate != h2


def test_empreinte_independante_de_la_forme_du_timestamp():
    # Un timestamp naïf et le même en UTC+offset doivent produire la
    # MÊME empreinte (canonicalisation) — sinon insert vs relecture DB
    # construiraient des hash différents (régression corrigée).
    import datetime as dt
    from alertes_siem import _normaliser_ts
    naive = dt.datetime(2026, 4, 1, 9, 43, 34)
    aware_utc = naive.replace(tzinfo=dt.timezone.utc)
    aware_paris = naive.replace(tzinfo=dt.timezone(
        dt.timedelta(hours=2)))           # 09:43+02 -> 07:43 UTC... diffère
    assert _normaliser_ts(naive) == "2026-04-01T09:43:34+00:00"
    assert _normaliser_ts(aware_utc) == "2026-04-01T09:43:34+00:00"
    # Un instant donné s'écrit toujours pareil en UTC, quelle que soit la
    # zone : 09:43+02:00 correspond à 07:43Z.
    assert _normaliser_ts(aware_paris) == "2026-04-01T07:43:34+00:00"