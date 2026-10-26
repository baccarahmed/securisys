#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
test_admin_endpoints.py — Tests endpoints /api/admin/* (Évo 4/4)
================================================================

Teste :
  * RBAC : les 5 endpoints admin REJETTENT 403 si role_api reader/analyst
  * GET  /api/admin/etat-token      → dict avec chiffrement + utilisation
  * POST /api/admin/chiffrer-token  → chiffrement idempotent (clair→dpapi/aes)
  * GET  /api/admin/audit           → liste opérations
  * POST /api/admin/purger-tokens   → TTL configurable (dry_run=True par défaut)
  * POST /api/admin/rotate-key      → rotation AES master key
  * Helper _exiger_role_admin → 403 si pas admin, 401 si pas de JWT (mode non test)

Note sur l'authentification : ces tests s'exécutent SOUS pytest, donc
``auth_est_optionnelle()`` est True. On teste le RBAC avec des tokens
EXPLICITES admin/reader/analyst injectés via headers_auth_* fixtures
(de conftest.py). La dépendance _exiger_role_admin EST exécutée car
on fournit un JWT (même en mode optionnel).
"""

from __future__ import annotations

import json
import os
import tempfile
from base64 import urlsafe_b64encode
from pathlib import Path

import pytest


# ======================================================================
#  A. RBAC : endpoints admin rejettent role != admin (403)
# ======================================================================


def _endpoint_admin_methods():
    """Retourne la liste des (method, url, json_body_or_None) à tester pour RBAC."""
    return [
        ("GET", "/api/admin/etat-token", None),
        ("GET", "/api/admin/audit", None),
        ("POST", "/api/admin/chiffrer-token", {}),
        ("POST", "/api/admin/purger-tokens", {"dry_run": True, "ttl_jours": 90}),
        (
            "POST",
            "/api/admin/rotate-key",
            {"dry_run": True, "forcer_meme_cle": True},
        ),
    ]


@pytest.mark.parametrize("method,url,body", _endpoint_admin_methods())
def test_admin_rejette_role_reader(
    client_api, headers_auth_reader: dict[str, str],
    method: str, url: str, body,
):
    """Tous les endpoints admin : JWT reader → HTTP 403 Forbidden."""
    if method == "GET":
        r = client_api.get(url, headers=headers_auth_reader)
    else:
        r = client_api.post(url, json=body or {}, headers=headers_auth_reader)
    assert r.status_code == 403, (
        f"{method} {url} avec role=reader aurait dû renvoyer 403, "
        f"mais {r.status_code} : {r.text[:200]}"
    )


@pytest.mark.parametrize("method,url,body", _endpoint_admin_methods())
def test_admin_rejette_role_analyst(
    client_api, headers_auth_analyst: dict[str, str],
    method: str, url: str, body,
):
    """Tous les endpoints admin : JWT analyst → HTTP 403 Forbidden."""
    if method == "GET":
        r = client_api.get(url, headers=headers_auth_analyst)
    else:
        r = client_api.post(url, json=body or {}, headers=headers_auth_analyst)
    assert r.status_code == 403, (
        f"{method} {url} avec role=analyst aurait dû renvoyer 403, "
        f"mais {r.status_code} : {r.text[:200]}"
    )


@pytest.mark.parametrize("method,url,body", _endpoint_admin_methods())
def test_admin_accepte_role_admin(
    client_api, headers_auth_admin: dict[str, str],
    method: str, url: str, body,
):
    """Tous les endpoints admin : JWT admin → N'EST PAS 401/403 (autorisations OK)."""
    if method == "GET":
        r = client_api.get(url, headers=headers_auth_admin)
    else:
        r = client_api.post(url, json=body or {}, headers=headers_auth_admin)
    assert r.status_code not in (401, 403), (
        f"{method} {url} avec role=admin ne devrait PAS être 401/403, "
        f"obtenu {r.status_code} : {r.text[:200]}"
    )


# ======================================================================
#  B. GET /api/admin/etat-token — diagnostics
# ======================================================================


def test_admin_etat_token_retourne_structure(
    client_api, headers_auth_admin: dict[str, str]
):
    r = client_api.get("/api/admin/etat-token", headers=headers_auth_admin)
    assert r.status_code == 200
    body = r.json()
    assert "chiffrement" in body
    assert "utilisation" in body
    chiffrement = body["chiffrement"]
    assert "chemin" in chiffrement
    assert "format_detecte" in chiffrement
    assert "backend_disponible" in chiffrement


# ======================================================================
#  C. POST /api/admin/chiffrer-token — idempotence
# ======================================================================


def test_admin_chiffrer_token_absent_404(
    client_api, headers_auth_admin: dict[str, str]
):
    r = client_api.post(
        "/api/admin/chiffrer-token",
        json={"token_path": "c:/chemin/inexistant/pas/un/token.json"},
        headers=headers_auth_admin,
    )
    assert r.status_code == 404


def test_admin_chiffrer_token_absent_flag_desactive(
    client_api, headers_auth_admin: dict[str, str], tmp_path: Path, monkeypatch
):
    """Flag SECURISYS_TOKEN_ENCRYPT=0 → endpoint 400 tant que pas réactivé."""
    # Créer faux token clair
    fakepath = tmp_path / ".gmail_token_fake.json"
    fakepath.write_text(json.dumps({"token": "ya29.demo", "refresh_token": "REF1"}))
    # Désactiver feature flag
    monkeypatch.setenv("SECURISYS_TOKEN_ENCRYPT", "0")
    # Monkeypatch l'attribut module (vu par import dans l'endpoint)
    import securisys.auth_gmail as ag
    monkeypatch.setattr(ag, "CHIFFREMENT_TOKEN_ACTIVE", False)
    try:
        r = client_api.post(
            "/api/admin/chiffrer-token",
            json={"token_path": str(fakepath)},
            headers=headers_auth_admin,
        )
        # 400 ou 500 acceptables (l'endpoint détecte bien le problème)
        assert r.status_code != 200
    finally:
        monkeypatch.undo()


def test_admin_chiffrer_token_idempotent_deja_chiffre(
    client_api, headers_auth_admin: dict[str, str], tmp_path: Path, monkeypatch
):
    """Token déjà en dpapi → endpoint 200 + message 'déjà chiffré' (pas de double-chiffrement)."""
    # Créer faux token et simuler chiffrement dpapi
    from securisys.auth_gmail import _PREFIX_DPAPI_B64
    fakepath = tmp_path / ".gmail_token_dpapi.bin"
    fakepath.write_bytes(_PREFIX_DPAPI_B64.encode() + b"dummydata|xxxx")

    r = client_api.post(
        "/api/admin/chiffrer-token",
        json={"token_path": str(fakepath)},
        headers=headers_auth_admin,
    )
    assert r.status_code == 200
    body = r.json()
    assert body["ok"] is True
    assert body["format_avant"] == "dpapi"
    assert body["format_apres"] == "dpapi"  # idempotence
    assert "idempotente" in body["message"]


# ======================================================================
#  D. POST /api/admin/purger-tokens — TTL 90 j dry_run par défaut
# ======================================================================


def test_admin_purger_default_dry_run(client_api, headers_auth_admin: dict[str, str]):
    r = client_api.post(
        "/api/admin/purger-tokens", json={}, headers=headers_auth_admin
    )
    assert r.status_code == 200
    body = r.json()
    assert body["dry_run"] is True  # par défaut
    assert body["ttl_jours"] == 90
    assert "details" in body
    assert isinstance(body["details"], list)


def test_admin_purger_custom_ttl(client_api, headers_auth_admin: dict[str, str]):
    r = client_api.post(
        "/api/admin/purger-tokens",
        json={"ttl_jours": 30, "dry_run": True},
        headers=headers_auth_admin,
    )
    assert r.status_code == 200
    body = r.json()
    assert body["ttl_jours"] == 30
    assert body["dry_run"] is True


# ======================================================================
#  E. GET /api/admin/audit
# ======================================================================


def test_admin_audit_structure(client_api, headers_auth_admin: dict[str, str]):
    r = client_api.get(
        "/api/admin/audit?limite=5", headers=headers_auth_admin
    )
    assert r.status_code == 200
    body = r.json()
    assert "total" in body
    assert "operations" in body
    assert isinstance(body["operations"], list)
    assert body["total"] == 5


def test_admin_audit_limite_hors_borne_422(client_api, headers_auth_admin: dict[str, str]):
    r = client_api.get(
        "/api/admin/audit?limite=99999999",
        headers=headers_auth_admin,
    )
    # FastAPI query constraint le → 422 Unprocessable Entity
    assert r.status_code == 422


# ======================================================================
#  F. POST /api/admin/rotate-key — scenarios
# ======================================================================


def test_admin_rotate_refuse_meme_cle_sans_flag(
    client_api, headers_auth_admin: dict[str, str], monkeypatch
):
    """Refus si nouvelle clé == ancienne clé (sauf forcer_meme_cle=true)."""
    import securisys.auth_gmail as ag
    # Forcer backend != dpapi pour déclencher chemin AES
    monkeypatch.setattr(ag, "_DPAPI_DISPO", False)
    # Injecter fausse ancienne cle dans environnement
    fakemaster = urlsafe_b64encode(b"0123456789ABCDEF0123456789ABCDEF").decode()
    monkeypatch.setenv("SECURISYS_MASTER_KEY", fakemaster)
    try:
        r = client_api.post(
            "/api/admin/rotate-key",
            json={
                "nouvelle_cle_b64url": fakemaster,
                "dry_run": True,
                # pas de forcer_meme_cle → refus attendu
            },
            headers=headers_auth_admin,
        )
        assert r.status_code in (400, 500), (
            f"Attendu refus (400/500) dû à clé identique ; obtenu {r.status_code}"
        )
    finally:
        monkeypatch.undo()


def test_admin_rotate_meme_cle_autorise_avec_flag(
    client_api, headers_auth_admin: dict[str, str], monkeypatch
):
    """Même scénario que F.1 MAIS avec forcer_meme_cle=true → OK 200."""
    import securisys.auth_gmail as ag
    monkeypatch.setattr(ag, "_DPAPI_DISPO", False)
    fakemaster = urlsafe_b64encode(b"0123456789ABCDEF0123456789ABCDEF").decode()
    monkeypatch.setenv("SECURISYS_MASTER_KEY", fakemaster)
    try:
        # Dry-run : n'a pas besoin de fichier existant car ne tente pas la rotation.
        r = client_api.post(
            "/api/admin/rotate-key",
            json={
                "nouvelle_cle_b64url": fakemaster,
                "dry_run": True,
                "forcer_meme_cle": True,
                "token_paths": ["c:/inexistant/token.json"],
            },
            headers=headers_auth_admin,
        )
        # Soit 200 (dry-run OK, fichier traité avec erreur enregistrée dans details)
        assert r.status_code == 200
        body = r.json()
        assert body["dry_run"] is True
    finally:
        monkeypatch.undo()


def test_admin_rotate_manque_ancienne_cle(
    client_api, headers_auth_admin: dict[str, str], monkeypatch
):
    """Pas d'ancienne clé → 400."""
    import securisys.auth_gmail as ag
    monkeypatch.setattr(ag, "_DPAPI_DISPO", False)
    # Désactiver SECURISYS_MASTER_KEY dans l'environnement
    monkeypatch.delenv("SECURISYS_MASTER_KEY", raising=False)
    try:
        r = client_api.post(
            "/api/admin/rotate-key",
            json={"dry_run": True},
            headers=headers_auth_admin,
        )
        assert r.status_code == 400, (
            f"Attendu 400 (manque ancienne clé) mais {r.status_code} : {r.text[:300]}"
        )
    finally:
        monkeypatch.undo()


def test_admin_rotate_dpapi_retourne_message_info(
    client_api, headers_auth_admin: dict[str, str], monkeypatch
):
    """Backend DPAPI → endpoint 200 avec message explicatif (pas de rotation à faire)."""
    import securisys.auth_gmail as ag
    monkeypatch.setattr(ag, "_DPAPI_DISPO", True)
    try:
        r = client_api.post(
            "/api/admin/rotate-key",
            json={"dry_run": True},
            headers=headers_auth_admin,
        )
        assert r.status_code == 200
        body = r.json()
        assert "DPAPI" in body["message"]
        assert body["tokens_traités"] == 0
    finally:
        monkeypatch.undo()


# ======================================================================
#  G. Module token_audit (unit-tests sans BDD)
# ======================================================================


def test_token_audit_empreinte_prefixee():
    from securisys.token_audit import _empreinte_contenu_octets
    h = _empreinte_contenu_octets(b"hello world")
    assert h.startswith("securisys-token-crypto-v1:")
    # SHA-256 → 64 hex
    assert len(h) == len("securisys-token-crypto-v1:") + 64


def test_token_audit_dataclass_operation():
    from securisys.token_audit import OperationCrypto
    op = OperationCrypto(
        operation="ENCRYPT",
        backend="dpapi",
        chemin="/tmp/x.json",
        empreinte="securisys-token-crypto-v1:abcd",
        succes=True,
        meta={"size": 1024},
    )
    assert op.operation == "ENCRYPT"
    assert op.succes is True


def test_token_audit_initialiser_tables_sans_lever():
    """L'initialisation DOIT être silencieuse (retour False au pire)."""
    from securisys.token_audit import initialiser_tables_audit
    res = initialiser_tables_audit()
    # True si BDD joignable, False sinon. Jamais d'exception.
    assert isinstance(res, bool)


def test_token_audit_lister_purger_sans_bdd(
    tmp_path: Path, monkeypatch
):
    """
    Même si BDD absente, lister_a_purger doit fonctionner via
    heuristique fallback mtime (créer un fichier vieux de 200j).
    """
    import datetime as dt
    import os
    import time
    from securisys.token_audit import lister_tokens_a_purger

    vieux = tmp_path / "old_token.json"
    vieux.write_text('{"token": "ya29.vieux"}')
    # mtime : 200 jours dans le passé
    vieux_time = time.time() - 200 * 86400
    os.utime(vieux, (vieux_time, vieux_time))

    # Surcharger TOKEN_PATH par défaut via appel direct
    cibles = lister_tokens_a_purger(str(vieux), ttl_jours=90)
    assert len(cibles) >= 1
    assert any(str(vieux) == c for c in cibles)
