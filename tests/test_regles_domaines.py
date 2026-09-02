#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
test_regles_domaines.py — Signal « domaine » anti-phishing (piste 5) :
règles pures + promesse « zéro faux positif » vérifiée sur le corpus
simulé réel (emails_2026.csv) et couverture du hameçonnage.
"""

import os

import pandas as pd

import regles_domaines as rd
from regles_domaines import analyser, domaine_suspect, extraire_domaine, \
    extraire_urls, requalifier

RACINE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DONNEES = os.path.join(RACINE, "email_security", "data", "emails_2026.csv")


def test_extraire_urls_et_domaines():
    texte = ("Cliquez ici : https://suivi-colis-express.top/paiement et "
             "aussi http://factures-recouvrement.net/consultation")
    urls = extraire_urls(texte)
    assert len(urls) == 2
    assert extraire_domaine(urls[0]) == "suivi-colis-express.top"


def test_domaine_suspect_fantaisiste_ou_imitation():
    signal, raisons = domaine_suspect("https://securisation-login.xyz/verif")
    assert signal is True
    assert any("xyz" in r for r in raisons)
    signal2, _ = domaine_suspect("http://reward-finances-magic.buzz/retrait")
    assert signal2 is True
    signal3, _ = domaine_suspect(
        "https://mutuelle-remboursement-reel.fr/solde")
    assert signal3 is True              # imitation malgré le .fr


def test_domaine_inconnu_mais_neutre_pas_suspect():
    assert domaine_suspect("https://www.exemple.com/actualite") == (False, [])
    assert domaine_suspect("https://docs.python.org/3/") == (False, [])


def test_referential_internet_jamais_signale():
    # Contrat démo : le domaine maison ne doit JAMAIS devenir suspect.
    assert domaine_suspect("https://entreprise-demo.fr") == (False, [])
    assert analyser("Bonjour, rdv ce soir en salle B, "
                    "https://entreprise-demo.fr/intranet")["marque"] is False


def test_requalification_unidirectionnelle():
    assert requalifier("SAIN", True) == "SUSPECT"
    assert requalifier("SAIN", False) == "SAIN"
    assert requalifier("HAMEÇONNAGE", True) == "HAMEÇONNAGE"
    assert requalifier("HAMEÇONNAGE", False) == "HAMEÇONNAGE"
    assert requalifier("SUSPECT", True) == "SUSPECT"


def test_zero_faux_positif_sur_le_corpus_legitime():
    corpus = pd.read_csv(DONNEES, encoding="utf-8")
    legitimes = corpus[corpus["label_phishing"] == 0]
    marques = [analyser(t)["marque"] for t in legitimes["texte"]]
    assert sum(marques) == 0            # aucun SAIN ne porte de lien douteux


def test_couverture_sur_le_hameconnage_simule():
    corpus = pd.read_csv(DONNEES, encoding="utf-8")
    hame = corpus[corpus["label_phishing"] == 1]
    signaux = [analyser(t)["marque"] for t in hame["texte"]]
    # La sous-couche domaine signale l'immense majorité des attaques.
    assert sum(signaux) / len(hame) >= 0.9