#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Tests unitaires virustotal_checker.py — mode mock, JAMAIS de vrai appel.
"""
from __future__ import annotations

from unittest.mock import patch

import pytest


class FakeResponse:
    def __init__(self, status_code=200, json_data=None):
        self.status_code = status_code
        self._json = json_data or {}

    def json(self):
        return self._json


@pytest.fixture
def sans_cle(monkeypatch):
    import virustotal_checker as vt
    monkeypatch.setattr(vt, "VT_API_KEY", None)
    yield


@pytest.fixture
def avec_cle(monkeypatch):
    import virustotal_checker as vt
    monkeypatch.setattr(vt, "VT_API_KEY", "fausse-cle-vt-test")
    yield


# ---------------------------------------------------------------- Helpers


def _rep_vt(malicious: int = 0, suspicious: int = 0,
            harmless: int = 60, undetected: int = 10, timeout: int = 0):
    return {
        "data": {
            "attributes": {
                "last_analysis_stats": {
                    "malicious": malicious,
                    "suspicious": suspicious,
                    "harmless": harmless,
                    "undetected": undetected,
                    "timeout": timeout,
                }
            }
        }
    }


# ---------------------------------------------------------------- Tests URL


def test_url_vide():
    import virustotal_checker as vt
    r = vt.scanner_url("")
    assert r["malveillant"] is False
    assert "url vide" in (r["erreur"] or "")


def test_cle_absente(sans_cle):
    import virustotal_checker as vt
    r = vt.scanner_url("http://evil.com")
    assert r["malveillant"] is False
    assert "VT_API_KEY absente" in (r["erreur"] or "")


def test_url_saine_seuil_non_atteint(avec_cle):
    import virustotal_checker as vt
    rep = _rep_vt(malicious=0, suspicious=0)
    with patch.object(vt.requests, "get", return_value=FakeResponse(200, rep)):
        r = vt.scanner_url("https://example.com")
    assert r["malveillant"] is False
    assert r["nb_moteurs_malveillants"] == 0


def test_url_malveillante_seuil_atteint(avec_cle):
    import virustotal_checker as vt
    rep = _rep_vt(malicious=5, suspicious=2, harmless=50, undetected=15)
    with patch.object(vt.requests, "get", return_value=FakeResponse(200, rep)):
        r = vt.scanner_url("http://evil.com/phish", seuil=2)
    # 5 + 2 = 7 moteurs malveillants/suspicious → seuil 2 dépassé
    assert r["malveillant"] is True
    assert r["nb_moteurs_malveillants"] == 7
    assert r["nb_moteurs_total"] == 72


def test_url_401_cle_invalide(avec_cle):
    import virustotal_checker as vt
    with patch.object(vt.requests, "get", return_value=FakeResponse(401)):
        r = vt.scanner_url("http://evil.com")
    assert r["malveillant"] is False
    assert "401" in (r["erreur"] or "")


def test_url_429_rate_limit(avec_cle):
    import virustotal_checker as vt
    with patch.object(vt.requests, "get", return_value=FakeResponse(429)):
        r = vt.scanner_url("http://evil.com")
    assert r["malveillant"] is False
    assert "429" in (r["erreur"] or "")


def test_url_exception_reseau(avec_cle):
    import virustotal_checker as vt
    with patch.object(vt.requests, "get", side_effect=TimeoutError("timeout")):
        r = vt.scanner_url("http://evil.com")
    assert r["malveillant"] is False
    assert "erreur reseau" in (r["erreur"] or "")


# ---------------------------------------------------------------- Tests IP / domaine


def test_ip_malveillante(avec_cle):
    import virustotal_checker as vt
    rep = _rep_vt(malicious=10, suspicious=1, harmless=40, undetected=20)
    with patch.object(vt.requests, "get", return_value=FakeResponse(200, rep)):
        r = vt.scanner_ip("1.2.3.4")
    assert r["malveillant"] is True  # 11 ≥ seuil IP=3


def test_domaine_sain(avec_cle):
    import virustotal_checker as vt
    rep = _rep_vt(malicious=0, suspicious=0)
    with patch.object(vt.requests, "get", return_value=FakeResponse(200, rep)):
        r = vt.scanner_domaine("example.com")
    assert r["malveillant"] is False


# ---------------------------------------------------------------- Lot urls_liste


def test_liste_urls_avec_au_moins_une_menace(avec_cle):
    import virustotal_checker as vt
    rep1 = _rep_vt(malicious=0, suspicious=0)
    rep2 = _rep_vt(malicious=6, suspicious=1)
    url_saine_id = vt._url_id("https://site-saine.com")

    def fake_get(url, *args, **kwargs):
        if url_saine_id in url:
            return FakeResponse(200, rep1)
        return FakeResponse(200, rep2)

    with patch.object(vt.requests, "get", side_effect=fake_get):
        r = vt.urls_liste(["https://site-saine.com", "https://site-malveillant.com"])
    assert r["malveillant"] is True
    assert r["detail_par_url"]["https://site-saine.com"]["malveillant"] is False
    assert r["detail_par_url"]["https://site-malveillant.com"]["malveillant"] is True
