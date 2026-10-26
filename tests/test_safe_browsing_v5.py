#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Tests unitaires safe_browsing_v5.py — JAMAIS d'appel réseau réel.
Tous les cas utilisent unittest.mock sur `requests.post` ou désactivent
l'API en passant une clé absente.
"""
from __future__ import annotations

from unittest.mock import MagicMock, patch

import pytest


# ---------------------------------------------------------------- Fixtures


class FakeResponse:
    def __init__(self, status_code=200, json_data=None):
        self.status_code = status_code
        self._json = json_data or {}

    def json(self):
        return self._json


@pytest.fixture
def sans_cle(monkeypatch):
    """Simule GSB_API_KEY absente."""
    import safe_browsing_v5 as sb
    monkeypatch.setattr(sb, "GSB_API_KEY", None)
    yield


@pytest.fixture
def avec_cle(monkeypatch):
    """Simule GSB_API_KEY présente."""
    import safe_browsing_v5 as sb
    monkeypatch.setattr(sb, "GSB_API_KEY", "fausse-cle-de-test")
    yield


# ---------------------------------------------------------------- Tests


def test_liste_vide_retourne_sans_menace():
    import safe_browsing_v5 as sb
    r = sb.verifier_urls([])
    assert r["menace"] is False
    assert r["urls_menacees"] == []
    assert r["erreur"] is None


def test_cle_absente_erreur_propre(sans_cle):
    import safe_browsing_v5 as sb
    r = sb.verifier_urls(["http://evil.com"])
    assert r["menace"] is False
    assert "GSB_API_KEY absente" in (r["erreur"] or "")


def test_verdict_menace_detectee(avec_cle):
    import safe_browsing_v5 as sb
    payload = {
        "matches": [
            {"threatType": "SOCIAL_ENGINEERING", "threat": {"url": "http://evil.com/phish"}},
            {"threatType": "MALWARE",              "threat": {"url": "http://evil.com/phish"}},
        ]
    }
    with patch.object(sb.requests, "post", return_value=FakeResponse(200, payload)) as mock_post:
        r = sb.verifier_urls(["http://evil.com/phish", "http://safe.com"])
        assert r["menace"] is True
        assert r["urls_menacees"] == ["http://evil.com/phish"]
        assert "SOCIAL_ENGINEERING" in r["detail_menaces"]["http://evil.com/phish"]
        assert "MALWARE" in r["detail_menaces"]["http://evil.com/phish"]
        assert mock_post.called


def test_verdict_aucune_menace(avec_cle):
    import safe_browsing_v5 as sb
    with patch.object(sb.requests, "post", return_value=FakeResponse(200, {})):
        r = sb.verifier_urls(["https://example.com"])
    assert r["menace"] is False
    assert r["urls_menacees"] == []


def test_403_cle_invalide(avec_cle):
    import safe_browsing_v5 as sb
    with patch.object(sb.requests, "post", return_value=FakeResponse(403)):
        r = sb.verifier_urls(["http://evil.com"])
    assert r["menace"] is False
    assert "403" in (r["erreur"] or "")


def test_429_rate_limit(avec_cle):
    import safe_browsing_v5 as sb
    with patch.object(sb.requests, "post", return_value=FakeResponse(429)):
        r = sb.verifier_urls(["http://evil.com"])
    assert r["menace"] is False
    assert "429" in (r["erreur"] or "")


def test_exception_reseau(avec_cle):
    import safe_browsing_v5 as sb
    boom = MagicMock(side_effect=ConnectionError("DNS down"))
    with patch.object(sb.requests, "post", boom):
        r = sb.verifier_urls(["http://evil.com"])
    assert r["menace"] is False
    assert "erreur reseau" in (r["erreur"] or "")


def test_raccourci_une_url(avec_cle):
    import safe_browsing_v5 as sb
    with patch.object(sb.requests, "post", return_value=FakeResponse(200, {})):
        r = sb.verifier_une_url("https://example.com")
    assert r["menace"] is False
