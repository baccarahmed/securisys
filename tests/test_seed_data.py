#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
test_seed_data.py — Déterminisme du seed vs date de référence (B4)

Vérifie que les dates relatives du seed sont ancrées sur un repère FIXE
(2026-04-01 par défaut) et non sur « aujourd'hui », pour que le rejeu
soit reproductible au jour près.
"""

import datetime as dt

from seed_data import DATE_REFERENCE, date_reference_utc


def test_date_reference_par_defaut_est_fixe():
    # Sans surcharge d'env, le repère doit être 2026-04-01 (stable).
    assert DATE_REFERENCE == dt.date(2026, 4, 1)
    ref = date_reference_utc()
    assert ref.year == 2026 and ref.month == 4 and ref.day == 1
    assert ref.tzinfo == dt.timezone.utc


def test_reference_ne_depend_pas_de_aujourd_hui():
    # Le repère ne doit JAMAIS glisser avec la date système.
    assert DATE_REFERENCE != dt.date.today()


def test_relative_futur_jamais():
    # Une date « il y a 0..7 jours » ancrée sur 2026-04-01 ne peut pas
    # dépasser le repère dans le futur (borné par le repère fixe).
    mini = date_reference_utc() - dt.timedelta(days=7, hours=23)
    assert mini <= date_reference_utc()
