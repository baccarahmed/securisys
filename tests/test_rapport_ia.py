#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
test_rapport_ia.py — Le « résumé IA » (NLG par règles) doit produire un
rapport valide, chiffré, en français, sur n'importe quelle métrique — et
un rapport complet sur les données réelles persistées.
"""

import os

from generer_rapport import assembler, collecter_metriques, phrases

RACINE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _echantillon() -> dict:
    return {
        "date": "01/01/2026", "nb_vev": 4645, "nb_vev_anom": 18,
        "nb_lot": 1032, "nb_lot_anom": 26, "nb_alertes": 26, "vp": 26,
        "precision": 1.0, "rappel": 1.0, "iso_seul": 11, "playbook_seul": 15,
        "motifs": {"volume_extreme": 4, "tentatives_multiples": 5,
                   "ip_externe": 3, "catalogue_sensible": 6,
                   "action_inattendue": 8},
        "nb_courriels": 600, "nb_hame": 180, "nb_suspects": 0,
        "rappel_courriel": (1.0, 180),
    }


def test_metriques_sur_donnees_reelles_persistees():
    m = collecter_metriques()
    assert m["nb_lot_anom"] == 26
    assert m["precision"] == 1.0 and m["rappel"] == 1.0
    assert m["nb_courriels"] == 600 and m["nb_hame"] == 180


def test_phrase_reste_un_texte_paragraphe_sans_espace_fantome():
    m = _echantillon()
    s = phrases(m)
    assert "{" not in s and "}" not in s
    assert s.count("\n") == 2          # trois phrases, pas un pavé
    assert "26" in s and "100%" in s


def test_phrase_du_bras_inferieur_si_rappel_faible():
    m = _echantillon()
    m["rappel"] = 0.40
    m["precision"] = 0.60
    assert "playbook SIEM" in phrases(m)


def test_rapport_complet_contient_les_7_sections():
    doc = assembler(_echantillon())
    for section in ["Synthèse exécutive", "Chiffres clés", "Détection d'anomalies",
                    "Anti-phishing", "Recommandations priorisées",
                    "Limites et hypothèses", "Note IA"]:
        assert section in doc, f"section « {section} » absente"


def test_generation_ecrit_le_fichier():
    import subprocess
    import sys
    cible = os.path.join(RACINE, "tests", "_sortie_test.md")
    subprocess.run([sys.executable,
                    os.path.join(RACINE, "rapport_ia", "generer_rapport.py"),
                    "--sortie", cible], check=True, capture_output=True,
                   text=True, encoding="utf-8")
    try:
        contenu = open(cible, encoding="utf-8").read()
        assert contenu.startswith("# Rapport d'audit")
        assert "Recommendations" not in contenu  # orthographe française
    finally:
        os.remove(cible)


def test_moteur_regles_de_moteur_llm_retourne_le_nlg():
    from moteur_llm import moteur
    texte, etiquette = moteur(_echantillon(), choix="regles")
    assert etiquette.startswith("NLG")
    assert "100%" in texte


def test_moteur_llm_exige_ollama_et_echoue_clairement(monkeypatch):
    import moteur_llm
    monkeypatch.setattr(moteur_llm, "ollama_disponible", lambda timeout=1.5: False)
    import pytest
    with pytest.raises(RuntimeError, match="Ollama injoignable"):
        moteur_llm.moteur(_echantillon(), choix="llm")


def test_moteur_auto_replie_sur_nlg_quand_ollama_absent(monkeypatch):
    import moteur_llm
    monkeypatch.setattr(moteur_llm, "ollama_disponible", lambda timeout=1.5: False)
    texte, etiquette = moteur_llm.moteur(_echantillon(), choix="auto")
    assert etiquette.startswith("NLG")
    assert "26" in texte