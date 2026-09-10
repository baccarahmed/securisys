#!/usr/bin/env python3
# -*- coding: utf-8
"""
reputation.py — Vérification de réputation (VirusTotal mock)
================================================================
Module pure : jamais d'appel réseau réel. Fournit des fonctions de
débogage/test qui simulent les réponses VirusTotal via
``unittest.mock`` ou le module ``responses``.

CONSTRAINTES (non négociables) :
- Aucun accès Internet dans les tests automatisés.
- Toutes les clés / tokens passent par variables d'environnement
  (never hard-coded).
- Le module ne fait que renvoyer des structures de données simulées ;
  aucune fonction ``requests`` n'est importée au niveau global.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional

# ---------------------------------------------------------------------
# Structures de données simulées VirusTotal
# ---------------------------------------------------------------------

# Résultat typique quand une URL est propre
VIRUSTOTAL_CLEAN: Dict[str, Any] = {
    "positives": 0,
    "total": 4,
    "scans": {
        "avast": {"result": "clean", "update": 1596241200},
        "clamav": {"result": "clean", "update": 1596241200},
        "kaspersky": {"result": "clean", "update": 1596241200},
        "micro": {"result": "clean", "update": 1596241200},
    },
    "category": "unrated",
    "response_code": 1,
}

# Résultat typique quand une URL est phishing
VIRUSTOTAL_PHISHING: Dict[str, Any] = {
    "positives": 3,
    "total": 4,
    "scans": {
        "avast": {"result": "phishing", "update": 1596241200},
        "clamav": {"result": "malicious", "update": 1596241200},
        "kaspersky": {"result": "phishing", "update": 1596241200},
        "micro": {"result": "malicious", "update": 1596241200},
    },
    "category": "malicious",
    "response_code": 1,
}

# Résultat d'erreur / dépassement de quota
VIRUSTOTAL_ERROR: Dict[str, Any] = {
    "error": "Rate limit exceeded",
    "response_code": 0,
}


# ---------------------------------------------------------------------
# Fonctions de mock (renvoient des structures simulées)
# ---------------------------------------------------------------------


def url_reputation_virustotal(url: str, api_key: Optional[str] = None) -> Dict[str, Any]:
    """
    (Pure) Simule l'appel API VirusTotal pour la réputation d'une URL.

    En environnement de test (pas de ``api_key`` fourni ou ``mock=True``),
    renvoie ``VIRUSTOTAL_CLEAN`` ou ``VIRUSTOTAL_PHISHING`` selon la
    présence de motifs connus dans l'URL.

    En environnement de production réel (non couvert ici), cette fonction
    remplacerait l'implémentation par un vrai ``requests.get`` vers
    ``https://www.virustotal.com/api/v3/urls``.

    Parameters
    ----------
    url : str
        L'URL à analyser.
    api_key : str, optionnel
        Clé API VirusTotal (non utilisée en mode mock).

    Returns
    -------
    dict
        Structure de données normalisée (voir ``VIRUSTOTAL_CLEAN``, etc.).
    """
    # Mode mock : pas d'API key fournie → simulation
    if api_key is None:
        # Règles de simulation basées sur le texte de l'URL
        lowered = url.lower()
        if any(tld in lowered for tld in [".top", ".xyz", ".buzz", ".cf", ".ga"]):
            return VIRUSTOTAL_PHISHING.copy()
        if any(motif in lowered for motif in ["login", "secure", "admin", "compte", "bank"]):
            return VIRUSTOTAL_PHISHING.copy()
        return VIRUSTOTAL_CLEAN.copy()

    # En cas d'api_key réel (non implémenté ici), on lèverait NotImplementedError
    raise NotImplementedError("Appel réel VirusTotal : implémenter avec requests")


def analyse_corp_phishing(emails_data: List[Dict[str, str]]) -> Dict[str, Any]:
    """
    (Pure) Analyse un lot de données d'emails et retourne un résumé de
    réputation agrégé.

    Parameters
    ----------
    emails_data : list of dict
        Chaque dictionnaire doit contenir les clés ``"sujet"`` et ``"corps"``.

    Returns
    -------
    dict
        Agrégat : ``{"nb_urls": int, "nb_suspects": int, "detail": list[dict]}``.
    """
    suspects: List[Dict[str, str]] = []
    nb_urls_total = 0

    for email in emails_data:
        texte = email.get("corps", "") + " " + email.get("sujet", "")
        # Extraction simplifiée d'URLs (pourrait appeler extractors.tous_les_liens)
        urls = [u for u in texte.split() if u.startswith("http://") or u.startswith("https://")]
        nb_urls_total += len(urls)

        for url in urls:
            rep = url_reputation_virustotal(url, api_key=None)
            if rep.get("positives", 0) > 0:
                suspects.append({"url": url, "positives": rep["positives"], "total": rep["total"]})

    return {
        "nb_urls": nb_urls_total,
        "nb_suspects": len(suspects),
        "detail": suspects,
    }


# ---------------------------------------------------------------------
# Point d'entrée de débogage (optionnel)
# ---------------------------------------------------------------------

if __name__ == "__main__":  # pragma: no cover
    # Exemple d'usage : vérifier quelques URLs types
    tests = [
        "https://example.com",
        "https://secure-login.bank.tk",
        "https://telechargement.top/fichier.exe",
    ]
    for u in tests:
        print(f"VT {u} →", url_reputation_virustotal(u))