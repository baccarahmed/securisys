#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
train_model.py — Apprentissage du classifieur anti-phishing
============================================================
Plateforme de sécurisation d'entreprise — Prototype
Phase 2, Étape 7 — Mise à jour Septembre 2026.

NOUVEAUTÉ Septembre 2026 :
  · Le TF-IDF est appris SUR LE TEXTE VISIBLE (BeautifulSoup), PLUS sur
    le HTML brut. Les fragments <a href="https://...">, balises <style>,
    attributs style ne polluent plus le vocabulaire.
  · Les features « structure HTML » (nb_liens, présence <form>, ratio
    texte/HTML) sont EXTRAITES SÉPARÉMENT et ENREGISTRÉES dans un objet
    metadata.json — destinées à un classifieur ultérieur ou à une
    concaténation avec le vecteur TF-IDF (non activé par défaut pour
    préserver l'interprétabilité GDPR terme-à-terme).

Méthodologie inchangée : découpage stratifié 80/20 — AUCUN entraînement
sur le jeu de test — class_weight=balanced.

USAGE :
  python train_model.py
  python train_model.py --data chemin.csv
"""

from __future__ import annotations

import argparse
import json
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

RACINE_MODULE = os.path.dirname(os.path.dirname(os.path.dirname(
    os.path.abspath(__file__)
)))
if RACINE_MODULE not in sys.path:
    sys.path.insert(0, RACINE_MODULE)
try:
    from extractors import extraire_texte_visible, metadonnees_structure_html
except ImportError:  # pragma: no cover
    def extraire_texte_visible(x): return x or ""
    def metadonnees_structure_html(x): return {}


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
DONNEES = os.path.join(RACINE, "..", "data")


def rapport(descr: str, y_reel: np.ndarray, y_predit: np.ndarray) -> None:
    print(f"  {descr:<20}: exactitude {accuracy_score(y_reel, y_predit):.2%} "
          f"precision {precision_score(y_reel, y_predit):.2%} "
          f"(faux + {int(confusion_matrix(y_reel, y_predit)[0, 1])}, "
          f"faux - {int(confusion_matrix(y_reel, y_predit)[1, 0])}) "
          f"rappel {recall_score(y_reel, y_predit):.2%} "
          f"F1 {f1_score(y_reel, y_predit):.2f}")


def _extraire_texte_visible_serie(serie: pd.Series) -> list[str]:
    """Applique extraire_texte_visible sur une colonne entière."""
    return [extraire_texte_visible(str(t)) for t in serie]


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

    # ---------- (NEW) Texte visible vs features structure ------------
    print("\n[NEW] Extraction TEXTE VISIBLE (BeautifulSoup) + "
          "métadonnées STRUCTURE HTML (séparées du TF-IDF)...")
    texte_visible = _extraire_texte_visible_serie(emails["texte"])
    meta_struct = [metadonnees_structure_html(str(t)) for t in emails["texte"]]
    agg_meta = {
        k: round(float(np.mean([m.get(k, 0) for m in meta_struct])), 3)
        for k in ["nb_liens_total", "nb_liens_domaines_diff", "contient_html",
                  "ratio_texte_vs_html", "nb_images", "presence_formulaire",
                  "urls_avec_ip"]
    }
    print(f"  [stats] moyennes structure : {agg_meta}")

    # ---------- TF-IDF + découpage (sur TEXTE VISIBLE) ----------------
    X_train_raw, X_test_raw, y_train, y_test, idx_train, idx_test = \
        train_test_split(
            texte_visible, y, np.arange(len(y)),
            test_size=0.20, random_state=42, stratify=y,
        )

    vectoriseur = TfidfVectorizer(
        ngram_range=(1, 2), sublinear_tf=True, max_features=10_000,
        strip_accents="unicode", min_df=2, stop_words=MOTS_OUTILS)
    X_train_cont = vectoriseur.fit_transform(X_train_raw)
    X_test_cont = vectoriseur.transform(X_test_raw)

    # ---------- Régression logistique ------------------------------------
    modele = LogisticRegression(C=1.0, max_iter=2_000, class_weight="balanced",
                                random_state=42)
    modele.fit(X_train_cont, y_train)
    pred_train = modele.predict(X_train_cont)
    pred_test = modele.predict(X_test_cont)

    print("\nÉVALUATION (texte visible SEUL — features structure JSON séparées) :")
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

    # Vérification GDPR : https / .com ne doivent plus dominer le vocabulaire
    print("\n[NEW] Vérif anti-fausse-corrélation (https / .com dans le top 30 PHISH ?) :")
    top_30_phish = {noms[i].lower() for i in rang[-30:]}
    marqueurs_polluants = ["https", "http", "com", "www", "href", "html"]
    for m in marqueurs_polluants:
        dans_top = m in top_30_phish
        print(f"    • \"{m}\" dans top-30 phish ? {'OUI ⚠️' if dans_top else 'NON ✅'}")

    # ---------- Réprise : ré-entraîner sur 100 % --------------------------
    modele_final = LogisticRegression(C=1.0, max_iter=2_000,
                                      class_weight="balanced", random_state=42)
    X_cont = vectoriseur.fit_transform(texte_visible)  # vocabulaire COMPLET (texte visible)
    modele_final.fit(X_cont, y)

    os.makedirs(RACINE, exist_ok=True)
    joblib.dump(modele_final, os.path.join(RACINE, "model.pkl"))
    joblib.dump(vectoriseur, os.path.join(RACINE, "vectorizer.pkl"))
    # (NEW) Enregistre les métadonnées de structure HTML et les seuils
    metadata = {
        "modele_version": "2.1-sep2026",
        "features_structure": agg_meta,
        "features_structure_keys": ["nb_liens_total", "nb_liens_domaines_diff",
                                     "contient_html", "ratio_texte_vs_html",
                                     "nb_images", "presence_formulaire",
                                     "urls_avec_ip"],
        "taille_corpus": len(emails),
        "sains": int((y == 0).sum()),
        "phish": int((y == 1).sum()),
        "remarque": (
            "Les features structure HTML sont séparées ; le classifieur final "
            "n'utilise que le TF-IDF du texte visible pour garantir "
            "l'interprétabilité terme-à-terme GDPR Art.22."
        ),
    }
    with open(os.path.join(RACINE, "metadata.json"), "w", encoding="utf-8") as f:
        json.dump(metadata, f, ensure_ascii=False, indent=2)
    print(f"\nArtefacts écrits : model.pkl, vectorizer.pkl, metadata.json "
          f"(dans {os.path.basename(RACINE)}/)")

    # ---------- Démo sur 6 messages forgés (incl. faux positifs historiques)
    essais = [
        "Réunion équipe lundi 10 h — avancement PRJ-2026, salle B-3, merci",
        "Votre compte est bloqué. Confirmez immédiatement vos identifiants : "
        "http://login-secure-app.xyz/mdp dans les 24 heures",
        # Faux positif historique #1 : facture interne légitime
        "Veuillez trouver ci-joint la facture N°FAC-2026-0098 pour le "
        "fournisseur informatique. Montant: 4500€, paiement par virement "
        "sur notre compte bancaire habituel. Lien vers l'intranet "
        "https://intranet.entreprise-demo.fr/factures.",
        # Faux positif historique #2 : reset MDP légitime
        "Bonjour, suite à votre demande, voici la procédure pour changer "
        "votre mot de passe sur l'intranet : allez dans Préférences > Sécurité. "
        "Aucun email ne vous demandera de donner ce mot de passe par réponse directe.",
        # Phishing sans URL (FN historique) — seul vocabulaire
        "URGENT: Appelez immédiatement le 08.99.00.12.34, votre carte bancaire "
        "a été utilisée à l'étranger. Donnez votre code confidentiel pour "
        "annuler l'opération et sécuriser votre compte.",
        # Newsletter légitime LinkedIn avec carte + lien
        "3 personnes ont consulté votre profil LinkedIn. Postulez aux offres "
        'en 1 clic via le site <a href="https://www.linkedin.com/jobs/">LinkedIn Jobs</a>. '
        "Paiement Premium possible par carte bancaire enregistrée sur votre compte.",
    ]
    print("\nDÉMO SUR 6 MESSAGES (incl. cas limites hist. du stress test) :")
    for texte in essais:
        tv = extraire_texte_visible(texte)
        p = float(modele_final.predict_proba(vectoriseur.transform([tv]))[0, 1])
        verdict = "HAMEÇONNAGE" if p >= 0.5 else ("SUSPECT" if p >= 0.3 else "SAIN")
        print(f"  [{verdict:<12} p={p:.0%}] {texte[:82]}")


def _parser() -> argparse.Namespace:
    p = argparse.ArgumentParser(description=__doc__.splitlines()[2])
    p.add_argument("--data", default=None,
                   help="CSV du corpus (défaut : data/emails_2026.csv).")
    return p.parse_args()


if __name__ == "__main__":
    main()