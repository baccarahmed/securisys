#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
test_phishing.py — Seuils de verdict et cohérence du classifieur réel
sur le corpus simulé (artefacts persistés model.pkl / vectorizer.pkl).
"""

import os

import joblib
import pandas as pd

from predict import SEUIL_DOUBLE, SEUIL_SUR, classe, termes_qui_penchent, \
    verdict

RACINE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DOSSIER_CLASSIF = os.path.join(RACINE, "email_security", "phishing_classifier")
DONNEES = os.path.join(RACINE, "email_security", "data", "emails_2026.csv")
VERDICTS = os.path.join(RACINE, "email_security", "data", "verdicts.csv")

_MODELE = None
_VECTORISEUR = None


def _artefacts():
    global _MODELE, _VECTORISEUR
    if _MODELE is None:
        _MODELE = joblib.load(os.path.join(DOSSIER_CLASSIF, "model.pkl"))
        _VECTORISEUR = joblib.load(
            os.path.join(DOSSIER_CLASSIF, "vectorizer.pkl"))
    return _MODELE, _VECTORISEUR


def test_seuils_de_verdict():
    assert verdict(0.90) == "HAMEÇONNAGE"      # ≥ 0.70
    assert verdict(SEUIL_SUR) == "HAMEÇONNAGE"
    assert verdict(0.10) == "SAIN"             # ≤ 0.35
    assert verdict(SEUIL_DOUBLE) == "SAIN"
    assert verdict(0.50) == "SUSPECT"          # zone de doute


def test_aucun_terme_votant_sur_texte_vide():
    _, v = _artefacts()
    assert termes_qui_penchent("", v, list(v.idf_)) == []


def test_verdict_stable_deterministe():
    modele, v = _artefacts()
    p1, v1, _, _ = classe("votre compte est bloque, cliquez http://evil.net", modele, v)
    p2, v2, _, _ = classe("votre compte est bloque, cliquez http://evil.net", modele, v)
    assert p1 == p2 and v1 == v2


def test_le_filtre_reel_ne_rate_aucun_hameconnage_du_corpus():
    # Régression Phase 2 : aucun message réellement hameçonné ne doit
    # passer pour « SAIN » à travers le filtre entraîné.
    modele, v = _artefacts()
    lot = pd.read_csv(DONNEES, encoding="utf-8")
    hame = lot[lot["label_phishing"] == 1].head(30)
    non_sains = 0
    for texte in hame["texte"]:
        _, verdict_obtenu, _, _ = classe(texte, modele, v)
        if verdict_obtenu != "SAIN":
            non_sains += 1
    assert non_sains == len(hame)


def test_le_filtre_ne_bloque_pas_le_courrier_sain_spamme():
    # La démo n'est PAS une certification : on mesure le taux de faux
    # positifs réel sur un échantillon de courriels sains et l'on s'assure
    # qu'il reste sous un seuil explicite, au lieu d'un « <= 1 » magique.
    modele, v = _artefacts()
    lot = pd.read_csv(DONNEES, encoding="utf-8")
    sains = lot[lot["label_phishing"] == 0].head(30)
    bloques = 0
    for texte in sains["texte"]:
        _, verdict_obtenu, _, _ = classe(texte, modele, v)
        if verdict_obtenu == "HAMEÇONNAGE":
            bloques += 1
    # Seuil de faux positifs revendiqué : ≤ 5 % (sur l'échantillon de 30).
    SEUIL_FAUX_POSITIFS = 0.05
    taux = bloques / len(sains)
    assert taux <= SEUIL_FAUX_POSITIFS, (
        f"Taux de faux positifs {taux:.0%} > {SEUIL_FAUX_POSITIFS:.0%} "
        f"sur {len(sains)} courriels sains."
    )


def test_corpus_simule_equilibre():
    lot = pd.read_csv(DONNEES, encoding="utf-8")
    assert len(lot) == 680
    assert int((lot["label_phishing"] == 0).sum()) == 500
    assert int((lot["label_phishing"] == 1).sum()) == 180