#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
config_secrets.py — Centralise le chargement des clés API externes.

Règle de sécurité : les vraies clés viennent de variables d'environnement
(ou de .env via python-dotenv) et JAMAIS d'un littéral dans le code source.
"""
from __future__ import annotations

import os
from typing import Optional

try:
    from dotenv import load_dotenv
    load_dotenv()  # charge .env à la racine ; écrase PAS les vars OS déjà présentes
    _DOTENV_OK = True
except ImportError:  # pragma: no cover - dépendance optionnelle mais recommandée
    _DOTENV_OK = False


def _cle(cle: str) -> Optional[str]:
    """Retourne la clé demandée ou None si absente/chaîne vide."""
    v = os.environ.get(cle, "") or ""
    return v.strip() or None


VT_API_KEY: Optional[str] = _cle("VT_API_KEY")
GSB_API_KEY: Optional[str] = _cle("GSB_API_KEY")


def diagnostics() -> dict[str, bool]:
    """Retourne un dict {clé: présente?} pour les tests/audit."""
    return {
        "dotenv_loaded": _DOTENV_OK,
        "VT_API_KEY": VT_API_KEY is not None,
        "GSB_API_KEY": GSB_API_KEY is not None,
    }


__all__ = ["VT_API_KEY", "GSB_API_KEY", "diagnostics"]
