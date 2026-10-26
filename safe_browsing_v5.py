#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
safe_browsing_v5.py — Client léger Google Safe Browsing v5.

Appelle l'endpoint public v5 `urls:check` et retourne un verdict booléen
(vrai = au moins une menace détectée). Gère :
  • HTTP 429 (rate limit) → considéré comme « indéterminé » → False
  • clé API absente → False + warning silencieux via champ `erreur`
  • timeout réseau → False

Fonction principale : verifier_urls(urls: list[str]) -> dict
Retour :
  {
    "menace": bool,             # True = au moins 1 URL dans une liste noire
    "urls_menacees": list[str],  # URLs effectivement listées
    "detail_menaces": dict,      # {url: [type_menace,...]}
    "erreur": str | None,        # message si appel échoué / clé absente
  }
"""
from __future__ import annotations

import json
import logging
from typing import Any, Optional

try:
    import requests
except ImportError:  # pragma: no cover
    requests = None  # type: ignore

from config_secrets import GSB_API_KEY

LOG = logging.getLogger(__name__)

# Catégories de menaces Safe Browsing pertinentes pour l'anti-phishing.
# Voir : https://developers.google.com/safe-browsing/v5/reference/rest/v5/ThreatType
_TYPES_MENACE_DEFAUT = [
    "SOCIAL_ENGINEERING",          # phishing classique
    "MALWARE",                     # malware drive-by
    "UNWANTED_SOFTWARE",           # PUP / scareware
    "SOCIAL_ENGINEERING_EXTENDED_COVERAGE",
]

_PLATFORMES_DEFAUT = ["ANY_PLATFORM"]
_ENTREES_DEFAUT = ["URL"]

_TIMEOUT = 7  # secondes, garde-fou anti-blocage sur le dashboard Streamlit


def verifier_urls(
    urls: list[str],
    types_menace: Optional[list[str]] = None,
    timeout: int = _TIMEOUT,
) -> dict[str, Any]:
    """
    Interroge Google Safe Browsing v5 sur une liste d'URLs.

    Si `urls` est vide ou `requests` manquant ou clé API absente → retour
    immédiat avec `menace=False` sans appel réseau.
    """
    retour: dict[str, Any] = {
        "menace": False,
        "urls_menacees": [],
        "detail_menaces": {},
        "erreur": None,
    }

    if not urls:
        return retour
    if requests is None:
        retour["erreur"] = "paquet 'requests' non installe"
        return retour
    if GSB_API_KEY is None:
        retour["erreur"] = "GSB_API_KEY absente (.env ou variable env)"
        return retour

    # --- Corps de requête v5 : /v5/threatMatches:find ---
    # (format stable ; endpoint urls:check étant parfois feature-flaggué)
    types_menace = types_menace or _TYPES_MENACE_DEFAUT
    payload = {
        "client": {
            "clientId": "securisys-demo",
            "clientVersion": "1.0.0",
        },
        "threatInfo": {
            "threatTypes": types_menace,
            "platformTypes": _PLATFORMES_DEFAUT,
            "threatEntryTypes": _ENTREES_DEFAUT,
            "threatEntries": [{"url": u} for u in urls],
        },
    }

    try:
        r = requests.post(
            "https://safebrowsing.googleapis.com/v5/threatMatches:find?key=" + GSB_API_KEY,
            # Si tu as activé « urls:check » sur ta console GCP :
            #   "https://safebrowsing.googleapis.com/v5/urls:check?key=" + GSB_API_KEY
            headers={"Content-Type": "application/json"},
            data=json.dumps(payload),
            timeout=timeout,
        )
    except Exception as exc:  # réseau / timeout / DNS
        retour["erreur"] = f"erreur reseau Safe Browsing: {exc}"
        return retour

    if r.status_code == 429:
        retour["erreur"] = "Safe Browsing: rate limite atteinte (HTTP 429)"
        return retour
    if r.status_code == 403:
        retour["erreur"] = "Safe Browsing: API key invalide/desactivee (HTTP 403)"
        return retour
    if r.status_code >= 400:
        retour["erreur"] = f"Safe Browsing: HTTP {r.status_code}"
        return retour

    try:
        data = r.json()
    except ValueError:
        retour["erreur"] = "Safe Browsing: reponse JSON invalide"
        return retour

    matches = data.get("matches") or []
    detail: dict[str, list[str]] = {}
    menacees: list[str] = []
    for m in matches:
        url = (m.get("threat") or {}).get("url")
        ttype = m.get("threatType", "INCONNU")
        if not url:
            continue
        detail.setdefault(url, [])
        if ttype not in detail[url]:
            detail[url].append(ttype)
        if url not in menacees:
            menacees.append(url)

    retour["menace"] = len(menacees) > 0
    retour["urls_menacees"] = menacees
    retour["detail_menaces"] = detail
    return retour


def verifier_une_url(url: str) -> dict[str, Any]:
    """Raccourci pour 1 URL seule."""
    return verifier_urls([url])


__all__ = ["verifier_urls", "verifier_une_url"]
