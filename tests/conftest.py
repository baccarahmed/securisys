#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
conftest.py — Configuration des tests (Phase 3, suite de validation)
====================================================================
Ajoute au sys.path les répertoires des modules afin qu'ils soient
importables par leur nom de script (ex. « from regles_siem import ... »),
exactement comme en exécution réelle.
"""

import os
import sys

RACINE = os.path.dirname(os.path.abspath(__file__))
CHEMINS = [
    RACINE,
    os.path.join(RACINE, "ai_modules", "anomaly_detection"),
    os.path.join(RACINE, "email_security"),
    os.path.join(RACINE, "email_security", "phishing_classifier"),
    os.path.join(RACINE, "auth"),
    os.path.join(RACINE, "database"),
    os.path.join(RACINE, "rapport_ia"),
]
for _c in CHEMINS:
    if _c not in sys.path:
        sys.path.insert(0, _c)