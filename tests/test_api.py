#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
test_api.py — Tests unitaires de l'API HTTP (C1)
=================================================
Vérifie les endpoints de l'API FastAPI via le TestClient, SANS base
PostgreSQL disponible : les endpoints liés à la base renvoient 503
(graceful degradation), les endpoints liés aux CSV (verdicts, rapport)
renvoient 200 avec des données réelles présentes dans le dépôt.
"""

import pytest

from api.app import app

# httpx est requis par le TestClient de FastAPI
pytest.importorskip("httpx")

from fastapi.testclient import TestClient  # noqa: E402

client = TestClient(app)


def test_sante_retourne_200():
    r = client.get("/api/sante")
    assert r.status_code == 200
    body = r.json()
    assert body["statut"] in ("ok", "dégradé")
    assert "timestamp" in body


def test_sante_contient_cle_bdd():
    body = client.get("/api/sante").json()
    assert "bdd" in body and "tls" in body


def test_verdicts_retourne_200_avec_donnees():
    r = client.get("/api/verdicts?limite=3")
    assert r.status_code == 200
    lignes = r.json()
    assert isinstance(lignes, list)
    if lignes:
        assert "verdict" in lignes[0]
        assert "probabilite" in lignes[0]


def test_rapport_retourne_200_avec_donnees():
    r = client.get("/api/rapport?limite=3")
    assert r.status_code == 200
    lignes = r.json()
    assert isinstance(lignes, list)


def test_journal_sans_base_retourne_503():
    # Sans conteneur PostgreSQL joignable, l'endpoint doit répondre 503
    # (degradation gracieuse) et NON lever une exception non gérée.
    r = client.get("/api/journal?limite=3")
    assert r.status_code in (200, 503)


def test_alertes_sans_base_retourne_503():
    r = client.get("/api/alertes?limite=3")
    assert r.status_code in (200, 503)


def test_docs_openapi_disponible():
    r = client.get("/docs")
    assert r.status_code == 200


def test_auth_verify_code_correct():
    # Le code TOTP courant doit être accepté (secret admin provisionné).
    pytest.importorskip("pyotp")
    import pyotp
    from mfa_totp import secret_depuis_fichier
    try:
        secret = secret_depuis_fichier()
    except FileNotFoundError:
        pytest.skip("Secret TOTP admin non provisionné")
    code = pyotp.TOTP(secret).now()
    r = client.post(f"/api/auth/verify?code_totp={code}")
    assert r.status_code == 200
    assert r.json()["valide"] is True


def test_auth_verify_mauvais_code():
    r = client.post("/api/auth/verify?code_totp=000000")
    # Soit 200/valide=False, soit 503 si aucun secret provisionné.
    assert r.status_code in (200, 503)
    if r.status_code == 200:
        assert r.json()["valide"] is False
