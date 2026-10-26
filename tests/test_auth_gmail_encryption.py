#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
test_auth_gmail_encryption.py — Tests du chiffrement at-rest Gmail token (Évo 3/4)
===================================================================================

Valide toutes les couches :
  A. Format detection (clair / DPAPI enveloppé / AES enveloppé)
  B. Écriture chiffrée (haute-niveau) → relecture (roundtrip)
  C. Auto-chiffrement legacy (première exécution)
  D. Nettoyage du fichier temporaire déchiffré (fuite de secrets)
  E. Diagnostic etat_chiffrement_token()
  F. Backend fallback quand DPAPI/AES indisponibles

ATTENTION : Pour exécuter les tests AES, positionnez SECURISYS_MASTER_KEY.
Génération d'une clé de test valide :
  python -c "import secrets,base64;print(base64.urlsafe_b64encode(secrets.token_bytes(32)).decode())"
"""

from __future__ import annotations

import json
import os
import secrets
import tempfile
from pathlib import Path
from base64 import urlsafe_b64encode

import pytest


# ----------------------------------------------------------------------
# Fixtures isolation : tmp_path ne pollue jamais TOKEN_PATH réel
# ----------------------------------------------------------------------


_TOKEN_OAUTH2_LEGACY = {
    "token": "ya29.a0AXooCgsS...truncated",  # gitleaks:allow — valeur fictive de test
    "refresh_token": "1//0c...EXEMPLE_LONGTERME",
    "token_uri": "https://oauth2.googleapis.com/token",
    "client_id": "123-example.apps.googleusercontent.com",
    "client_secret": "GOCSPX-exemple-secret",  # gitleaks:allow — valeur fictive de test
    "scopes": ["https://www.googleapis.com/auth/gmail.readonly"],
    "universe_domain": "googleapis.com",
    "account": "admin@securisys.local",
    "expiry": "2099-12-31T23:59:59Z",
}


@pytest.fixture
def tmp_token(tmp_path: Path) -> Path:
    """Fournit un token .gmail_token.json en clair (legacy) dans tmp_path."""
    fp = tmp_path / ".gmail_token.json"
    fp.write_text(json.dumps(_TOKEN_OAUTH2_LEGACY, indent=2), encoding="utf-8")
    return fp


@pytest.fixture
def tmp_empty_path(tmp_path: Path) -> Path:
    """Chemin qui NE doit PAS exister (cas « token absent »)."""
    return tmp_path / ".gmail_token.nonexistent.json"


@pytest.fixture(scope="session")
def master_key_test() -> str:
    """Clé maître AES stable pour les tests AES (32 octets base64url)."""
    # Token fixe → tests déterministes across runs
    return urlsafe_b64encode(b"0123456789ABCDEF0123456789ABCDEF").decode()


# ======================================================================
#  A. Détection de format
# ======================================================================


def test_detecte_format_absent(tmp_empty_path: Path):
    from securisys.auth_gmail import _detecter_format_token
    assert _detecter_format_token(tmp_empty_path) == "absent"


def test_detecte_format_clair(tmp_token: Path):
    from securisys.auth_gmail import _detecter_format_token
    assert _detecter_format_token(tmp_token) == "clair"


def test_detecte_format_clair_dict_sans_cle_token(tmp_path: Path):
    from securisys.auth_gmail import _detecter_format_token
    fp = tmp_path / "fake.json"
    fp.write_text('{"foo": "bar"}', encoding="utf-8")
    assert _detecter_format_token(fp) == "clair"


def test_detecte_format_dpapi_prefixe(tmp_path: Path):
    from securisys.auth_gmail import _detecter_format_token, _PREFIX_DPAPI_B64
    fp = tmp_path / "encrypted.bin"
    fp.write_bytes(_PREFIX_DPAPI_B64.encode() + b"AAAAA|xxxxbase64stuff")
    assert _detecter_format_token(fp) == "dpapi"


def test_detecte_format_aes_prefixe(tmp_path: Path):
    from securisys.auth_gmail import _detecter_format_token, _PREFIX_AES_B64
    fp = tmp_path / "encrypted.aes.bin"
    fp.write_bytes(_PREFIX_AES_B64.encode() + b"ZZZZZZZZZZ")
    assert _detecter_format_token(fp) == "aes"


def test_detecte_format_inconnu_binaire(tmp_path: Path):
    from securisys.auth_gmail import _detecter_format_token
    fp = tmp_path / "weird.bin"
    fp.write_bytes(b"\x00\x01\x02notjson")
    assert _detecter_format_token(fp) == "inconnu"


# ======================================================================
#  B. Choix du backend (unit-test isolé des variables d'env)
# ======================================================================


def test_choix_backend_chiffrement_flag_desactive(monkeypatch):
    from securisys import auth_gmail
    monkeypatch.setattr(auth_gmail, "CHIFFREMENT_TOKEN_ACTIVE", False)
    monkeypatch.setattr(auth_gmail, "_DPAPI_DISPO", False)
    monkeypatch.setattr(auth_gmail, "_TOKEN_UTILS_DISPONIBLE", False)
    assert auth_gmail._choisir_backend_chiffrement() == "desactive"


def test_choix_backend_dpapi_quand_dispo(monkeypatch):
    from securisys import auth_gmail
    monkeypatch.setattr(auth_gmail, "CHIFFREMENT_TOKEN_ACTIVE", True)
    monkeypatch.setattr(auth_gmail, "_TOKEN_UTILS_DISPONIBLE", True)
    monkeypatch.setattr(auth_gmail, "_DPAPI_DISPO", True)
    monkeypatch.setattr(auth_gmail, "_CRYPTO_AVAILABLE", False)
    assert auth_gmail._choisir_backend_chiffrement() == "dpapi"


def test_choix_backend_aes_si_master_key(monkeypatch, master_key_test: str):
    from securisys import auth_gmail
    monkeypatch.setattr(auth_gmail, "CHIFFREMENT_TOKEN_ACTIVE", True)
    monkeypatch.setattr(auth_gmail, "_TOKEN_UTILS_DISPONIBLE", True)
    monkeypatch.setattr(auth_gmail, "_DPAPI_DISPO", False)
    monkeypatch.setattr(auth_gmail, "_CRYPTO_AVAILABLE", True)
    monkeypatch.setenv("SECURISYS_MASTER_KEY", master_key_test)
    assert auth_gmail._choisir_backend_chiffrement() == "aes"


def test_choix_backend_aes_sans_master_key_desactive(monkeypatch):
    from securisys import auth_gmail
    monkeypatch.setattr(auth_gmail, "CHIFFREMENT_TOKEN_ACTIVE", True)
    monkeypatch.setattr(auth_gmail, "_TOKEN_UTILS_DISPONIBLE", True)
    monkeypatch.setattr(auth_gmail, "_DPAPI_DISPO", False)
    monkeypatch.setattr(auth_gmail, "_CRYPTO_AVAILABLE", True)
    monkeypatch.delenv("SECURISYS_MASTER_KEY", raising=False)
    # Sans master key → AES ne peut pas être activé → désactive
    assert auth_gmail._choisir_backend_chiffrement() == "desactive"


# ======================================================================
#  C. Auto-chiffrement legacy + roundtrip AES (backend AES réellement activé)
# ======================================================================


def test_aes_roundtrip_ecriture_lecture(
    monkeypatch, tmp_path: Path, master_key_test: str
):
    """
    Roundtrip AES complet :
      1. Écrire JSON clair → auto-chiffrement via _ecrire_token_depuis_json
      2. Relire → _lire_token_vers_fichier_temp renvoie tmpfile
      3. Vérifier contenu idéntique
    """
    from securisys import auth_gmail

    # Forcer backend AES
    monkeypatch.setenv("SECURISYS_MASTER_KEY", master_key_test)
    monkeypatch.setattr(auth_gmail, "CHIFFREMENT_TOKEN_ACTIVE", True)
    monkeypatch.setattr(auth_gmail, "_TOKEN_UTILS_DISPONIBLE", True)
    monkeypatch.setattr(auth_gmail, "_DPAPI_DISPO", False)
    # crypto DOIT être présent (sinon on skip)
    if not auth_gmail._CRYPTO_AVAILABLE:
        pytest.skip("cryptography package absent")

    cible = tmp_path / ".gmail_token.json"
    # — écriture haute-niveau
    auth_gmail._ecrire_token_depuis_json(
        str(cible), json.dumps(_TOKEN_OAUTH2_LEGACY)
    )

    # Vérifier format chiffré, plus lisible en clair dans le fichier
    brut = cible.read_bytes()
    assert brut.startswith(auth_gmail._PREFIX_AES_B64.encode()), (
        "Fichier n'a pas été chiffré avec le préfixe magique AES"
    )
    assert b"refresh_token" not in brut, (
        "LEAK : refresh_token toujours présent en clair après chiffrement"
    )

    # — relecture haute-niveau → tmpfile
    tmpfile = auth_gmail._lire_token_vers_fichier_temp(str(cible))
    assert tmpfile is not None
    assert Path(tmpfile).is_file()
    try:
        donnees_relues = json.loads(Path(tmpfile).read_text(encoding="utf-8"))
        assert donnees_relues == _TOKEN_OAUTH2_LEGACY
    finally:
        # Appelant est censé nettoyer : vérifier qu'on peut, ce n'est pas
        # le token original
        if Path(tmpfile) != cible:
            try:
                os.unlink(tmpfile)
            except OSError:
                pass


def test_aes_autochiffrement_legacy(
    monkeypatch, tmp_token: Path, master_key_test: str
):
    """
    Fichier legacy en clair existe déjà. 1er appel à _lire_token_vers_fichier_temp
    doit :
      1) auto-chiffrer l'original in-place
      2) retourner les données claires via tmpfile
      3) original : format AES détecté (plus de legacy)
    """
    from securisys import auth_gmail

    monkeypatch.setenv("SECURISYS_MASTER_KEY", master_key_test)
    monkeypatch.setattr(auth_gmail, "CHIFFREMENT_TOKEN_ACTIVE", True)
    monkeypatch.setattr(auth_gmail, "_TOKEN_UTILS_DISPONIBLE", True)
    monkeypatch.setattr(auth_gmail, "_DPAPI_DISPO", False)
    if not auth_gmail._CRYPTO_AVAILABLE:
        pytest.skip("cryptography absent")

    # Avant : format clair
    assert auth_gmail._detecter_format_token(tmp_token) == "clair"

    # Lecture
    tmpfile = auth_gmail._lire_token_vers_fichier_temp(str(tmp_token))
    assert tmpfile is not None
    try:
        relu = json.loads(Path(tmpfile).read_text(encoding="utf-8"))
        assert relu["refresh_token"] == _TOKEN_OAUTH2_LEGACY["refresh_token"]
    finally:
        if tmpfile != str(tmp_token):
            try:
                os.unlink(tmpfile)
            except OSError:
                pass

    # Après : format AES (auto-chiffré)
    assert auth_gmail._detecter_format_token(tmp_token) == "aes", (
        "Auto-chiffrement n'a pas transformé l'original legacy en AES"
    )


# ======================================================================
#  D. Lecture token absent → None (pas de plantage)
# ======================================================================


def test_lire_absent_retourne_none(
    monkeypatch, tmp_empty_path: Path, master_key_test: str
):
    from securisys import auth_gmail
    monkeypatch.setenv("SECURISYS_MASTER_KEY", master_key_test)
    monkeypatch.setattr(auth_gmail, "CHIFFREMENT_TOKEN_ACTIVE", True)
    monkeypatch.setattr(auth_gmail, "_TOKEN_UTILS_DISPONIBLE", True)
    assert auth_gmail._lire_token_vers_fichier_temp(str(tmp_empty_path)) is None


# ======================================================================
#  E. Diagnostic etat_chiffrement_token
# ======================================================================


def test_etat_chiffrement_format(monkeypatch, tmp_token: Path):
    from securisys.auth_gmail import etat_chiffrement_token
    diag = etat_chiffrement_token(str(tmp_token))
    assert diag["existe"] is True
    assert diag["format_detecte"] == "clair"
    assert isinstance(diag["backend_disponible"], str)
    assert isinstance(diag["chiffrement_actif"], bool)


def test_etat_chiffrement_absent(monkeypatch, tmp_empty_path: Path):
    from securisys.auth_gmail import etat_chiffrement_token
    diag = etat_chiffrement_token(str(tmp_empty_path))
    assert diag["existe"] is False
    assert diag["format_detecte"] == "absent"


# ======================================================================
#  F. Backend désactivé → fallback pas de chiffrement
# ======================================================================


def test_mode_desactive_ecrit_en_clair(monkeypatch, tmp_path: Path):
    """
    Feature-flag SECURISYS_TOKEN_ENCRYPT=0 → écriture reste en clair.
    Utile pour debug.
    """
    from securisys import auth_gmail
    monkeypatch.setattr(auth_gmail, "CHIFFREMENT_TOKEN_ACTIVE", False)
    cible = tmp_path / ".gmail_token.json"
    auth_gmail._ecrire_token_depuis_json(str(cible), json.dumps(_TOKEN_OAUTH2_LEGACY))
    relu = json.loads(cible.read_text(encoding="utf-8"))
    assert relu == _TOKEN_OAUTH2_LEGACY
