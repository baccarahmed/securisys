#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
virustotal_checker.py — Client léger VirusTotal v3.

Règles métier implémentées (paramétrables) :
  • Une URL est dite MALVEILLANTE si >= 2 moteurs antivirus la marque
    "malicious" (défaut SEUIL_VT_MOTEURS_URL = 2).
  • Une adresse IP est MALVEILLANTE si >= 3 moteurs.
  • Le ratio malveillance (community_score) n'est PAS utilisé — on préfère
    le compte absolu de moteurs (plus stable, RGPD-compliant car déterministe).

Fonctions :
  scanner_url(url: str)        -> dict
  scanner_ip(ip: str)          -> dict
  scanner_domaine(d: str)      -> dict
Racines communes : {
    "malveillant": bool,
    "nb_moteurs_malveillants": int,
    "nb_moteurs_total": int,
    "erreur": str | None,
    "raw": dict | None,   # réponse brute VirusTotal (None si échec)
  }
"""
from __future__ import annotations

import base64
import logging
from typing import Any, Optional

try:
    import requests
except ImportError:  # pragma: no cover
    requests = None  # type: ignore

from config_secrets import VT_API_KEY

LOG = logging.getLogger(__name__)

SEUIL_VT_MOTEURS_URL = 2  # >= 2 moteurs → URL malveillante
SEUIL_VT_MOTEURS_IP  = 3  # >= 3 moteurs → IP malveillante
SEUIL_VT_MOTEURS_DOM = 2  # >= 2 moteurs → domaine malveillant
_TIMEOUT = 8

_BASE = "https://www.virustotal.com/api/v3"


def _headers() -> dict[str, str]:
    return {"x-apikey": VT_API_KEY or "", "Accept": "application/json"}


def _url_id(url: str) -> str:
    """Encodage base64 URL-safe sans padding (convention VirusTotal v3)."""
    b = url.encode("utf-8")
    return base64.urlsafe_b64encode(b).decode("ascii").rstrip("=")


def _parse_last_analysis(data: dict[str, Any]) -> tuple[int, int]:
    """Retourne (nb_malveillants, nb_total) depuis last_analysis_stats."""
    stats = ((data.get("data") or {}).get("attributes") or {}).get("last_analysis_stats") or {}
    mal = int(stats.get("malicious", 0))
    sus = int(stats.get("suspicious", 0))
    # Par conservatisme escalade-only : on compte aussi suspicious.
    total = (
        int(stats.get("harmless", 0))
        + mal
        + sus
        + int(stats.get("undetected", 0))
        + int(stats.get("timeout", 0))
    )
    return (mal + sus), max(total, 0)


def _requete(chemin: str) -> tuple[Optional[dict[str, Any]], Optional[str]]:
    """Retourne (json_ok, erreur) pour un chemin relatif VT."""
    if requests is None:
        return None, "paquet 'requests' non installe"
    if VT_API_KEY is None:
        return None, "VT_API_KEY absente (.env ou variable env)"
    try:
        r = requests.get(_BASE + chemin, headers=_headers(), timeout=_TIMEOUT)
    except Exception as exc:
        return None, f"erreur reseau VirusTotal: {exc}"
    if r.status_code == 429:
        return None, "VirusTotal: rate limite atteinte (HTTP 429)"
    if r.status_code == 401:
        return None, "VirusTotal: API key invalide (HTTP 401)"
    if r.status_code == 404:
        return None, "VirusTotal: ressource inconnue (HTTP 404)"
    if r.status_code >= 400:
        return None, f"VirusTotal: HTTP {r.status_code}"
    try:
        return r.json(), None
    except ValueError:
        return None, "VirusTotal: reponse JSON invalide"


def _emballer(data: Optional[dict[str, Any]], erreur: Optional[str], seuil: int) -> dict[str, Any]:
    out: dict[str, Any] = {
        "malveillant": False,
        "nb_moteurs_malveillants": 0,
        "nb_moteurs_total": 0,
        "erreur": erreur,
        "raw": data,
    }
    if data and not erreur:
        mal, total = _parse_last_analysis(data)
        out["nb_moteurs_malveillants"] = mal
        out["nb_moteurs_total"] = total
        out["malveillant"] = mal >= seuil
    return out


# ---------------------------------------------------------------- API publiques


def scanner_url(url: str, seuil: int = SEUIL_VT_MOTEURS_URL) -> dict[str, Any]:
    """Scanner 1 URL via l'endpoint /urls/<base64url>."""
    if not url:
        return _emballer(None, "url vide", seuil)
    data, err = _requete("/urls/" + _url_id(url))
    # Note : pas de POST automatique à /urls (soumission de scan) pour ne
    # pas envoyer d'URLs internes démo à un service externe sans consentement.
    return _emballer(data, err, seuil)


def scanner_ip(ip: str, seuil: int = SEUIL_VT_MOTEURS_IP) -> dict[str, Any]:
    if not ip:
        return _emballer(None, "ip vide", seuil)
    data, err = _requete("/ip_addresses/" + ip)
    return _emballer(data, err, seuil)


def scanner_domaine(domaine: str, seuil: int = SEUIL_VT_MOTEURS_DOM) -> dict[str, Any]:
    if not domaine:
        return _emballer(None, "domaine vide", seuil)
    data, err = _requete("/domains/" + domaine)
    return _emballer(data, err, seuil)


def urls_liste(urls: list[str], seuil: int = SEUIL_VT_MOTEURS_URL) -> dict[str, Any]:
    """Version lot (appels séquentiels). Retour consolidé.

    Retour : { malveillant: bool, detail_par_url: {url: verdict_dict}, erreur: str|None }
    """
    detail: dict[str, dict[str, Any]] = {}
    mal_global = False
    une_erreur: Optional[str] = None
    for u in urls:
        v = scanner_url(u, seuil=seuil)
        detail[u] = v
        if v["malveillant"]:
            mal_global = True
        if v["erreur"] and not une_erreur:
            une_erreur = v["erreur"]
    return {
        "malveillant": mal_global,
        "detail_par_url": detail,
        "erreur": une_erreur,
    }


__all__ = [
    "scanner_url", "scanner_ip", "scanner_domaine", "urls_liste",
    "SEUIL_VT_MOTEURS_URL", "SEUIL_VT_MOTEURS_IP", "SEUIL_VT_MOTEURS_DOM",
]
