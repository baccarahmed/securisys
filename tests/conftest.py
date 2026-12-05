#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
conftest.py — Fixtures pytest partagées pour tous les tests
=========================================================

Fournit :
  * client_api : TestClient FastAPI préconfiguré
  * token_admin_jwt / token_analyst_jwt / token_reader_jwt :
      → jetons JWT pré-signés pour les 3 rôles
  * headers_auth_* : en-têtes HTTP Authorization: Bearer <token> prêts à l'emploi
  * auth_optional : active explicitement SECURISYS_AUTH_OPTIONAL=1 (auto-activé sous pytest)
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

import pytest

# Garantir la racine du projet sur sys.path
_RACINE = Path(__file__).resolve().parent
if str(_RACINE) not in sys.path:
    sys.path.insert(0, str(_RACINE))

# Ajouter les sous-répertoires contenant des modules importés par les tests
# (aucun __init__.py dans ces dossiers, donc ce ne sont pas des packages)
for _sous_dir in (
    "ai_modules/anomaly_detection",
    "database",
    "dashboard",
    "email_security/phishing_classifier",
    "rapport_ia",
):
    _chemin = str(_RACINE / _sous_dir)
    if _chemin not in sys.path:
        sys.path.insert(0, _chemin)

# ----------------------------------------------------------------------
# Activation explicite du mode auth-optionnel pour les tests
# ----------------------------------------------------------------------

os.environ.setdefault("SECURISYS_AUTH_OPTIONAL", "1")
os.environ.setdefault("SECURISYS_ENV", "test")
os.environ.setdefault("SECURISYS_TEST_SUBJECT", "test_admin")
os.environ.setdefault("SECURISYS_TEST_ROLE", "admin")


# ----------------------------------------------------------------------
# Fixtures JWT
# ----------------------------------------------------------------------


@pytest.fixture(scope="session")
def token_admin_jwt() -> str:
    """Token JWT signé pour le rôle ``admin`` (compte test_admin)."""
    from securisys.jwt_auth import creer_token_test
    return creer_token_test("admin")


@pytest.fixture(scope="session")
def token_analyst_jwt() -> str:
    """Token JWT signé pour le rôle ``analyst``."""
    from securisys.jwt_auth import creer_token_test
    return creer_token_test("analyst")


@pytest.fixture(scope="session")
def token_reader_jwt() -> str:
    """Token JWT signé pour le rôle ``reader``."""
    from securisys.jwt_auth import creer_token_test
    return creer_token_test("reader")


@pytest.fixture(scope="session")
def headers_auth_admin(token_admin_jwt: str) -> dict[str, str]:
    """En-têtes HTTP Authorization: Bearer pour ``admin``."""
    return {"Authorization": f"Bearer {token_admin_jwt}"}


@pytest.fixture(scope="session")
def headers_auth_analyst(token_analyst_jwt: str) -> dict[str, str]:
    """En-têtes HTTP Authorization: Bearer pour ``analyst``."""
    return {"Authorization": f"Bearer {token_analyst_jwt}"}


@pytest.fixture(scope="session")
def headers_auth_reader(token_reader_jwt: str) -> dict[str, str]:
    """En-têtes HTTP Authorization: Bearer pour ``reader``."""
    return {"Authorization": f"Bearer {token_reader_jwt}"}


# ----------------------------------------------------------------------
# Fixtures client API
# ----------------------------------------------------------------------


@pytest.fixture(scope="session")
def app_fastapi():
    """Application FastAPI (depuis api.app."""
    # httpx est requis par TestClient — on skip doucement si absent
    pytest.importorskip("httpx", reason="httpx requis pour TestClient")
    from api.app import app as _app
    return _app


@pytest.fixture(scope="session")
def client_api(app_fastapi):
    """TestClient FastAPI prêt à l'emploi."""
    from fastapi.testclient import TestClient
    return TestClient(app_fastapi)
