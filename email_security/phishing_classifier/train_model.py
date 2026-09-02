#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
train_model.py — Apprentissage du classifieur anti-phishing
============================================================
Plateforme de sécurisation d'entreprise — Prototype
Phase 2, Étape 7.

Objectif : apprendre à classer un courriel comme « legime » (0) ou
« hameçonnage » (1) à partir de son seul TEXTE (sujet + corps), puis
garantir une lecture OBJECTIVE des performances.

Pile choisie (libre, robuste, rapide) :
  - TF-IDF (TfidfVectorizer) : chaque message devient un vecteur où un
    terme est d'autant plus pondéré qu'il est localement fréquent et
    globalement rare. Classique et efficace pour le bag-of-words.
  - Régression logistique : perceptron linéaire régularisé qui n'apprend
    ni arbre ni réseau, mais des poids par terme — lisible et honnête.
    La proximité de la frontière de décision devient une probabilité.

Méthodologie :
  1. découpage stratifié 80 % / 20 % (jamais de test dans le train) ;
  2. apprentissage DES SEULES données du train (le TF-IDF est installé
     sur le train, pas sur les deux) ;
  3. métriques principales sur le jeu de test : exactitude, précision
     (des alertes émises, combien sont réelles ?), rappel (des attaques
     réelles, combien sont bloquées ?), F1, matrice de confusion ;
  4. visualisation des termes les plus discriminants (hameçonnage d'un
     côté, légitime de l'autre) ;
  5. ré-apprentissage final sur 100 % et enregistrement du modèle.

USAGE :
  python train_model.py
  python train_model.py --data chemin.csv
"""

from __future__ import annotations

import argparse
import os
import sys

import joblib
import numpy as np
import pandas as pd
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (accuracy_score, confusion_matrix, f1_score,
                             precision_score, recall_score)
from sklearn.model_selection import train_test_split

# Quelques mots-outils fréquents du français (arrêt de "français" absent
# de sklearn) ; le séparateur INSÉRÉ « SEP » entre sujet et corps est
# volontairement ignoré par le vectoriseur.
MOTS_OUTILS = """
a au aux avec ce cette ces cet dans de des du elle en et eu il ils je la le
les leur leurs lui ma mais me mes mon meme ne nos notre nous on ou par pas
pour qu que quel quelle dont quelles quels qui sa se ses son sur ta te tes
toi ton tu un une vos votre vous cest d la suite sep bonjour bonsoir
madame monsieur cher chers chere cheres merci salutations cordialement bien
veuillez veuille trouverez trouveras ci joint pj suite objet question savoir
voulez allez svp plait pouvez pouvez-vous dans les heures jours semaines
mois annee toutes chacun faire passer
""".split()

RACINE = os.path.dirname(os.path.abspath(__file__))
DONNEES = os.path.join(RACINE, "..", "data")     # corpus au niveau parent


def rapport(descr: str, y_reel: np.ndarray, y_predit: np.ndarray) -> None:
    print(f"  {descr:<20}: exactitude {accuracy_score(y_reel, y_predit):.2%} "
          f"precision {precision_score(y_reel, y_predit):.2%} "
          f"(faux + {int(confusion_matrix(y_reel, y_predit)[0, 1])}, "
          f"faux - {int(confusion_matrix(y_reel, y_predit)[1, 0])}) "
          f"rappel {recall_score(y_reel, y_predit):.2%} "
          f"F1 {f1_score(y_reel, y_predit):.2f}")


def main() -> None:
    try:
        sys.stdout.reconfigure(encoding="utf-8")
        sys.stderr.reconfigure(encoding="utf-8")
    except (AttributeError, ValueError):
        pass

    args = _parser()
    chemin_donnees = args.data or os.path.join(DONNEES, "emails_2026.csv")
    emails = pd.read_csv(chemin_donnees, encoding="utf-8")
    y = emails["label_phishing"].to_numpy(dtype=int)
    print(f"Corpus : {len(emails)} courriels, "
          f"{int(y.sum())} hameçonnages ({y.mean():.1%})")

    # ---------- TF-IDF + découpage --------------------------------------
    X_train, X_test, y_train, y_test = train_test_split(
        emails["texte"], y, test_size=0.20, random_state=42, stratify=y)

    vectoriseur = TfidfVectorizer(
        ngram_range=(1, 2), sublinear_tf=True, max_features=10_000,
        strip_accents="unicode", min_df=2, stop_words=MOTS_OUTILS)
    X_train_cont = vectoriseur.fit_transform(X_train)
    X_test_cont = vectoriseur.transform(X_test)

    # ---------- Régression logistique ------------------------------------
    modele = LogisticRegression(C=1.0, max_iter=2_000, class_weight="balanced",
                                random_state=42)
    modele.fit(X_train_cont, y_train)
    pred_train = modele.predict(X_train_cont)
    pred_test = modele.predict(X_test_cont)

    print("\nÉVALUATION (le classifieur poids-à-terme, frontière lisible) :")
    rapport("entraînement", y_train, pred_train)
    rapport("test (jamais vu)", y_test, pred_test)
    conf = confusion_matrix(y_test, pred_test)
    print(f"  matrice de confusion (test) :\n"
          f"      réel légitime | {conf[0][0]} sain   | {conf[0][1]} faux + "
          f"| = {conf[0].sum()}\n"
          f"      réel phishing | {conf[1][0]} manqués | {conf[1][1]} bloqués "
          f"| = {conf[1].sum()}")

    # ---------- Termes les plus discriminants -----------------------------
    noms = vectoriseur.get_feature_names_out()
    poids = np.asarray(modele.coef_[0])
    rang = np.argsort(poids)
    print("\n10 TERMES LES PLUS SIGNALETIQUES DU HAMEÇONNAGE  :")
    for i in rang[-10:][::-1]:
        print(f"    {noms[i]:<22} poids {poids[i]:+.3f}")
    print("10 TERMES LES PLUS SIGNALETIQUES DES MESSAGES SAINS :")
    for i in rang[:10]:
        print(f"    {noms[i]:<22} poids {poids[i]:+.3f}")

    # ---------- Réprise : ré-entraîner sur 100 % --------------------------
    modele_final = LogisticRegression(C=1.0, max_iter=2_000,
                                      class_weight="balanced", random_state=42)
    X_cont = vectoriseur.fit_transform(emails["texte"])  # vocabulaire complet
    modele_final.fit(X_cont, y)

    os.makedirs(RACINE, exist_ok=True)
    joblib.dump(modele_final, os.path.join(RACINE, "model.pkl"))
    joblib.dump(vectoriseur, os.path.join(RACINE, "vectorizer.pkl"))
    print(f"\nArtefacts écrits : model.pkl, vectorizer.pkl "
          f"(dans {os.path.basename(RACINE)}/)")

    # ---------- Démo sur 3 messages forgés à la main ----------------------
    essais = [
        "Réunion équipe lundi 10 h — avancement PRJ-2026, salle B-3, merci",
        "Votre compte est bloqué. Confirmez immédiatement vos identifiants : "
        "http://login-secure-app.xyz/mdp dans les 24 heures",
        "Bonjour, votre facture de 4 500 € reste impayée. Règlement sous peine "
        "de procédure : https://factures-recouvrement.net",
    ]
    print("\nDÉMO SUR 3 MESSAGES INÉDITS (fiabilité du filtre sur pièces) :")
    for texte in essais:
        p = float(modele_final.predict_proba(vectoriseur.transform([texte]))[0, 1])
        verdict = "HAMEÇONNAGE" if p >= 0.5 else ("SUSPECT" if p >= 0.3 else "SAIN")
        print(f"  [{verdict:<12} p={p:.0%}] {texte[:72]}")


def _parser() -> argparse.Namespace:
    p = argparse.ArgumentParser(description=__doc__.splitlines()[2])
    p.add_argument("--data", default=None,
                   help="CSV du corpus (défaut : data/emails_2026.csv).")
    return p.parse_args()


if __name__ == "__main__":
    main()