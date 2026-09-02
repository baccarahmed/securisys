#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
test_mfa_totp.py — Primitives TOTP (RFC 6238) : code valide accepté,
code faux refusé, code périmé refusé, URI de provisionnement conforme.
Pure (aucune base de données requise) — unitaire par conception.
"""

import time

import pyotp

from mfa_totp import code_courant, generer_secret, uri_provisionnement, \
    verifier_code


def test_generation_secret_base32():
    s = generer_secret()
    assert isinstance(s, str) and len(s) >= 26   # 160 bits → 32 caractères B32
    assert all(c in "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567" for c in s)


def test_uri_provisionnement_conforme():
    uri = uri_provisionnement(generer_secret())
    assert uri.startswith("otpauth://totp/")
    assert "issuer=Securisys-Demo" in uri or "Securisys-Demo" in uri


def test_code_courant_accepte():
    s = generer_secret()
    assert verifier_code(s, code_courant(s))


def test_code_incorrect_refuse():
    s = generer_secret()
    assert not verifier_code(s, "000000")


def test_code_petime_refuse():
    s = generer_secret()
    stale = pyotp.TOTP(s).at(int(time.time()) - 120)   # 2 fenêtres en arrière
    assert not verifier_code(s, stale)


def test_code_du_rang_suivant_accepte_par_tolerance():
    s = generer_secret()
    prochain = pyotp.TOTP(s).at(int(time.time()) + 30)   # +1 fenêtre
    assert verifier_code(s, prochain)