#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
predict.py — Correction en temps réel d'un courriel isolé ou d'un lot
=====================================================================
Plateforme de sécurisation d'entreprise — Prototype
Phase 2, Étape 7.

Charge les artefacts produits par « train_model.py » (model.pkl pour la
régression logistique, vectorizer.pkl pour le TF-IDF) et classe un
courriel par son TEXTE seul.

Rendre le verdict EXPLICABLE : en plus de la probabilité d'hameçonnage,
le script affiche les termes du message qui poussent le plus vers le
verdict (les poids de la régression logistique restent interprétables —
c'est le choix délibéré d'un modèle « carré » pour la démonstration).

Modes :
  --text "..."      classe un unique message passé en argument ;
  --csv lot.csv     classe chaque ligne (colonnes « sujet », « corps »
                    éventuellement concaténées) et la recopie augmentée ;
  --interactif      invite de saisie jusqu'à « q ».

USAGE :
  python predict.py --text "votre compte est bloque, cliquez ..."
  python predict.py --csv ../data/emails_2026.csv
"""

from __future__ import annotations

import argparse
import os
import sys

import joblib
import pandas as pd

import regles_domaines as rd

RACINE = os.path.dirname(os.path.abspath(__file__))

SEUIL_SUR = 0.70     # au-dessus : hameçonnage quasi certain
SEUIL_DOUBLE = 0.35  # en dessous : message sain ; entre : douteux


def verdict(probabilite: float) -> str:
    if probabilite >= SEUIL_SUR:
        return "HAMEÇONNAGE"
    if probabilite <= SEUIL_DOUBLE:
        return "SAIN"
    return "SUSPECT"


def termes_qui_penchent(texte: str, vectoriseur, coefficients: list) -> list[str]:
    """
    Le FAT 5 des termes (mots ou bigrammes) présents, par poids du modèle,
    afin d'expliciter la décision (réservé aux termes « votants » > 0).
    """
    contenu = vectoriseur.transform([texte]).tocoo()
    noms = vectoriseur.get_feature_names_out()
    poids = [(noms[col], float(coefficients[col]))
             for _, col, _ in zip(contenu.row, contenu.col, contenu.data)]
    poids = sorted(poids, key=lambda t: t[1], reverse=True)
    return [f"{mot} ({p:+.2f})" for mot, p in poids[:5] if p > 0]


def classe(texte: str, modele, vectoriseur) -> tuple[float, str, list[str]]:
    p = float(modele.predict_proba(vectoriseur.transform([texte]))[0, 1])
    return p, verdict(p), termes_qui_penchent(texte, vectoriseur,
                                              list(modele.coef_[0]))


def main() -> None:
    try:
        sys.stdout.reconfigure(encoding="utf-8")
        sys.stderr.reconfigure(encoding="utf-8")
    except (AttributeError, ValueError):
        pass

    args = _parser()
    modele = joblib.load(os.path.join(RACINE, "model.pkl"))
    vectoriseur = joblib.load(os.path.join(RACINE, "vectorizer.pkl"))

    # ---------- 1. Message unique (--text) --------------------------------
    if args.text:
        p, verdict_msg, top = classe(args.text, modele, vectoriseur)
        signal = rd.analyser(args.text)
        verdict_msg = rd.requalifier(verdict_msg, signal["marque"])
        print(f"Probabilité d'hameçonnage : {p:.0%}")
        print(f"Verdict                   : {verdict_msg}")
        if signal["domaines_suspects"]:
            print("Signal domaine            : " +
                  " | ".join(signal["raisons"]))
        if top:
            print("Termes qui font pencher  : " + ", ".join(top))
        return

    # ---------- 2. Lot de messages (--csv) --------------------------------
    if args.csv:
        emails = pd.read_csv(args.csv, encoding="utf-8")
        if "texte" in emails.columns:
            texte_col = emails["texte"]
        else:
            texte_col = emails["sujet"].fillna("") + " " + emails["corps"].fillna("")
        resultats = []
        for texte in texte_col:
            p, verdict_msg, _ = classe(texte, modele, vectoriseur)
            signal = rd.analyser(texte)
            if not args.sans_hybride:
                verdict_msg = rd.requalifier(verdict_msg, signal["marque"])
            resultats.append({
                "probabilite": round(p, 3),
                "verdict": verdict_msg,
                "site_suspect": int(signal["marque"]),
                "raisons_site": "; ".join(signal["raisons"]),
            })
        sortie = emails.copy()
        for cle in ("probabilite", "verdict", "site_suspect", "raisons_site"):
            sortie[cle] = [r[cle] for r in resultats]
        chemin = args.sortie or os.path.join(
            RACINE, "..", "data", "verdicts.csv")
        sortie.to_csv(chemin, index=False, encoding="utf-8")
        nb_hame = int((sortie["verdict"] == "HAMEÇONNAGE").sum())
        nb_dout = int((sortie["verdict"] == "SUSPECT").sum())
        nb_site = int(sortie["site_suspect"].sum())
        print(f"{len(sortie):,} messages classés : {nb_hame} hameçonnages, "
              f"{nb_dout} suspects → {chemin}")
        print(f"  sous-couche domaine (URL/domaines suspects) : "
              f"{nb_site} message(s) signalé(s)")
        if "label_phishing" in sortie.columns:
            crap = sortie[sortie["label_phishing"] == 1]
            ok = int((crap["verdict"] == "HAMEÇONNAGE").sum() +
                     (crap["verdict"] == "SUSPECT").sum())
            print(f"  Rappel sur le lot (hameçonnages réels signalés) : "
                  f"{ok}/{len(crap)} = {ok / max(1, len(crap)):.0%}")
        return

    # ---------- 3. Saisie interactive (--interactif) -----------------------
    print("Saisissez des messages (q pour quitter) :")
    while True:
        try:
            texte = input("> ")
        except (EOFError, KeyboardInterrupt):
            break
        if texte.strip().lower() == "q":
            break
        if not texte.strip():
            continue
        p, verdict_msg, top = classe(texte, modele, vectoriseur)
        print(f"   p={p:.0%}  {verdict_msg}"
              + (f"   ({', '.join(top)})" if top else ""))


def _parser() -> argparse.Namespace:
    p = argparse.ArgumentParser(description=__doc__.splitlines()[2])
    p.add_argument("--text", default=None, help="Message unique à classer.")
    p.add_argument("--csv", default=None, help="Lot de messages (CSV).")
    p.add_argument("--sortie", default=None,
                   help="Fichier de sortie pour --csv (défaut : data/verdicts.csv).")
    p.add_argument("--interactif", action="store_true",
                   help="Boucle de saisie manuelle.")
    p.add_argument("--sans-hybride", action="store_true",
                   help="Désactive la requalification par signal domaine "
                        "(le signal est quand même journalisé).")
    return p.parse_args()


if __name__ == "__main__":
    main()