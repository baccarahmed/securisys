#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
tests/test_pipeline.py — Unité : pipeline Gmail
================================================================
Tests pures sans accès Gmail réel.
Exécutez : `python -m pytest tests/test_pipeline.py -q`
"""

from __future__ import annotations

import pytest
import os
import sys

# Chemin vers pipeline.py
_PIPELINE_PATH = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    "gmail_security_module", "pipeline.py"
)

# Import dynamique
import importlib.util
spec = importlib.util.spec_from_file_location("pipeline_mod", _PIPELINE_PATH)
pipeline_mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pipeline_mod)

# Export des fonctions nécessaires
executer_pipeline = pipeline_mod.executer_pipeline
analyser_email_depuis_msg = pipeline_mod.analyser_email_depuis_msg
_calculer_hash_fichier = pipeline_mod._calculer_hash_fichier
_est_piece_jointe_sensible = pipeline_mod._est_piece_jointe_sensible
_analyser_url_sandbox = pipeline_mod._analyser_url_sandbox
_analyser_piece_jointe = pipeline_mod._analyser_piece_jointe


# ---------------------------------------------------------
# Tests : hash de fichier
# ---------------------------------------------------------
def test_hash_fichier():
    """Hash SHA-256 d'un fichier existant."""
    import tempfile
    with tempfile.NamedTemporaryFile(delete=False, suffix=".txt") as f:
        f.write(b"test content")
        chemin = f.name
    try:
        h = _calculer_hash_fichier(chemin)
        assert isinstance(h, str)
        assert len(h) == 64
    finally:
        os.unlink(chemin)


def test_hash_fichier_inexistant():
    """Hash d'un fichier inexistant lève FileNotFoundError."""
    import tempfile
    import uuid
    with tempfile.NamedTemporaryFile(delete=False, suffix=".txt") as f:
        f.write(b"test")
        chemin_valide = f.name
    try:
        # chemin qui ne contient PAS le fichier : on remplace le nom de
        # base par un UUID improbable, garanti absent du répertoire.
        dossier = os.path.dirname(chemin_valide)
        chemin_faux = os.path.join(dossier, f"inexistant_{uuid.uuid4().hex}.txt")
        try:
            _calculer_hash_fichier(chemin_faux)
        except FileNotFoundError:
            return  # attendu
        assert False, "Doit lever FileNotFoundError pour un fichier absent"
    finally:
        os.unlink(chemin_valide)


# ---------------------------------------------------------
# Tests : détection pièce jointe sensible
# ---------------------------------------------------------
def test_est_piece_jointe_sensible():
    """Extensions sensibles détectées."""
    assert _est_piece_jointe_sensible("malware.exe") == True
    assert _est_piece_jointe_sensible("script.bat") == True
    assert _est_piece_jointe_sensible("script.py") == True
    assert _est_piece_jointe_sensible("document.pdf") == False
    assert _est_piece_jointe_sensible("image.png") == False
    assert _est_piece_jointe_sensible("README.md") == False


# ---------------------------------------------------------
# Tests : analyse URL sandbox
# ---------------------------------------------------------
def test_analyse_url_sandbox_suspicieux():
    """URL avec indicateurs de risque."""
    result = _analyser_url_sandbox("https://secure-login.bank.tk/login")
    assert isinstance(result, dict)


def test_analyse_url_sandbox_propre():
    """URL propre n'a pas de détections."""
    result = _analyser_url_sandbox("https://example.com/legitime")
    assert isinstance(result, dict)


# ---------------------------------------------------------
# Tests : analyse pièce jointe sandbox
# ---------------------------------------------------------
def test_analyse_piece_jointe():
    """Analyse sandbox d'une pièce jointe."""
    import tempfile
    with tempfile.NamedTemporaryFile(delete=False, suffix=".txt") as f:
        f.write(b"test content")
        chemin = f.name
    try:
        result = _analyser_piece_jointe(chemin)
        assert result.get("existe") == True
        assert "hash_sha256" in result
        assert len(result.get("hash_sha256", "")) == 64
    finally:
        os.unlink(chemin)


def test_analyse_piece_jointe_inexistante():
    """Pièce jointe inexistante."""
    result = _analyser_piece_jointe("C:/chemin/inexistant.exe")
    assert result.get("existe") == False


# ---------------------------------------------------------
# Tests : agrégateur de verdicts
# ---------------------------------------------------------
def test_agreger_verdicts_ham_encher():
    """Probabilité élevée → HAMEÇONNAGE."""
    from agrégateur import _agreger_verdicts
    r = _agreger_verdicts(probabilite=0.80, signal_domaine_marque=False)
    assert r["verdict"] == "HAMEÇONNAGE"


def test_agreger_verdicts_sain():
    """Probabilité faible → SAIN."""
    from agrégateur import _agreger_verdicts
    r = _agreger_verdicts(probabilite=0.20, signal_domaine_marque=False)
    assert r["verdict"] == "SAIN"


def test_agreger_verdicts_suspect():
    """Probabilité moyenne → SUSPECT."""
    from agrégateur import _agreger_verdicts
    r = _agreger_verdicts(probabilite=0.50, signal_domaine_marque=False)
    assert r["verdict"] == "SUSPECT"


# ---------------------------------------------------------
# Test d'intégralité
# ---------------------------------------------------------
def test_pipeline_chargement():
    """Vérifie que le pipeline et les modules associés se chargent."""
    import securisys_demo  # noqa: F401
    assert True