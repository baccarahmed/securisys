#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
train_isolation_forest.py — Entraînement du moteur de détection (PyOD +
playbook SIEM)
======================================================================
Plateforme de sécurisation d'entreprise — Prototype
Phase 2, Étape 6.

Objectif : apprendre, sur la chronique des accès en base, un détecteur
d'anomalies À DEUX ÉTAGES, puis quantifier HONNÊTEMENT son apport.

  Étage 1 — Isolation Forest (PyOD, Liu et al. 2008). Non-supervisé,
  il s'appuie sur les seules caractéristiques des événements pour
  isoler les points singuliers : plus un point exige peu de coupes
  d'arbre pour être isolé, plus il est anormal. Il est efficace en
  haute dimension et sans étiquettes — idéal face à des attaques rares
  et inconnues.

  Étage 2 — Playbook SIEM (regles_siem.py). Règles déterministes
  dont les seuils sont apprises sur une fenêtre de référence saine
  (baseline) : volume extrême par action, force brute, IP externe,
  accès à un catalogue sensible, action inédite.

  Détection finale = union des deux étages (classique en SOC).

Méthodologie d'évaluation (transparente et reproductible) :
  1. découpage train 80 % / test 20 % stratifié sur la vérité terrain ;
  2. apprentissage UNIQUEMENT sur le train (aucune fuite du test) ;
  3. Isolation Forest : sélection d'un seuil maximalisant F1 sur le TRAIN ;
  4. playbook : appris sur les seuls événements normaux du train ;
  5. mesure de chaque étage puis de leur union (train ET test) ;
  6. ré-apprentissage final sur 100 % des données, enregistrement des
     artefacts.

La colonne « est_anomalie » ne sert QU'À VALIDER : ni l'Isolation Forest
(apprentissage non supervisé) ni l'apprentissage des seuils du playbook
(restreint aux normaux) ne la consultent.

USAGE :
  python train_isolation_forest.py
  python train_isolation_forest.py --data chemin.csv --model-dir model/
"""

from __future__ import annotations

import argparse
import json
import os
import sys

import joblib
import numpy as np
import pandas as pd
from sklearn.metrics import accuracy_score, average_precision_score, f1_score
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler
from pyod.models.iforest import IForest

from features_db_logs import construire_matrice
from regles_siem import alerte_regles, appliquer_regles, calculer_regles
from combiner_playbooks import combiner_playbooks, fenetres_reference


def choisir_seuil_optimal(scores_train: np.ndarray,
                          y_train: np.ndarray) -> tuple[float, float]:
    """
    Sélectionne le seuil de décision maximalisant le F1 sur le TRAIN.

    Aucun exemple du test n'est utilisé : c'est le contrat d'une
    évaluation honnête. Les scores PyOD sont normalisés 0-1 (1 = très
    anormal) ; on balaie donc [0 ; 1] pour trouver la meilleure coupure.
    """
    meilleur_f1, meilleur_seuil = 0.0, 0.5
    for seuil in np.linspace(0.0, 1.0, 200):
        f1 = f1_score(y_train, scores_train >= seuil)
        if f1 > meilleur_f1:
            meilleur_f1, meilleur_seuil = f1, float(seuil)
    return meilleur_seuil, meilleur_f1


def rapport(descr: str, y_reel: np.ndarray, y_predit: np.ndarray) -> None:
    """Affiche la ligne de métrique en français."""
    y_reel = np.asarray(y_reel, dtype=int)
    y_predit = np.asarray(y_predit, dtype=int)
    if y_reel.sum() == 0:
        print(f"  {descr:<26}: (aucune anomalie réelle dans ce lot)")
        return
    vrais_positifs = int((y_predit[y_reel == 1] == 1).sum())
    precision = vrais_positifs / max(1, int(y_predit.sum()))
    rappel = vrais_positifs / float(y_reel.sum())
    print(f"  {descr:<26}: précision {precision:.0%}  rappel {rappel:.0%}  "
          f"F1 {f1_score(y_reel, y_predit):.2f}  "
          f"exactitude {accuracy_score(y_reel, y_predit):.2%}")


def main() -> None:
    try:
        sys.stdout.reconfigure(encoding="utf-8")
        sys.stderr.reconfigure(encoding="utf-8")
    except (AttributeError, ValueError):
        pass

    args = _parser()
    fenetres = None
    if args.fenetres:
        try:
            fenetres = [int(j) for j in str(args.fenetres).split(",")
                        if j.strip()]
        except ValueError:
            raise SystemExit("--fenetres attend des entiers, ex. 7,30")
        if len(fenetres) < 2:
            raise SystemExit("--fenetres : fournissez au moins 2 horizons.")
    racine = os.path.dirname(os.path.abspath(__file__))
    chemin_donnees = args.data or os.path.join(racine, "data", "logs_acces_db.csv")
    repertoire_modele = args.model_dir or os.path.join(racine, "model")
    os.makedirs(repertoire_modele, exist_ok=True)

    logs = pd.read_csv(chemin_donnees, encoding="utf-8")
    y = logs["est_anomalie"].to_numpy(dtype=int)
    print(f"Données : {len(logs):,} événements "
          f"({int(y.sum())} anomalies = {y.mean():.2%})")

    X, colonnes = construire_matrice(logs)
    normalisateur = StandardScaler().fit(X)
    X_std = normalisateur.transform(X)

    # ---------- Découpage strict train / test -------------------------
    idx_train, idx_test = train_test_split(np.arange(len(logs)),
                                           test_size=0.20, random_state=42,
                                           stratify=y)
    X_train, X_test = X_std[idx_train], X_std[idx_test]
    y_train, y_test = y[idx_train], y[idx_test]

    # ---------- Étage 1 : Isolation Forest (apprentissage non supervisé) --
    contamination = max(float(y.mean()), 0.001)
    modele = IForest(n_estimators=300, contamination=contamination,
                     random_state=42, n_jobs=-1)
    modele.fit(X_train)
    scores_train = modele.decision_function(X_train)
    seuil, _ = choisir_seuil_optimal(scores_train, y_train)
    scores_test = modele.decision_function(X_test)

    # ---------- Étage 2 : playbook SIEM appris sur les normaux ----------
    # Fenêtre de référence saine  = événements normaux du TRAIN uniquement
    # (les anomalies du train sont EXCLUES : une fenêtre propre = « 90
    # jours sans incident » ; le playbook n'a jamais vu les attaques).
    # Avec --fenetres 7,30 : on apprend UN playbook par horizon puis on
    # les fusionne STRICTEMENT (combiner_playbooks) — gage contre la
    # dérive lente. Sans le flag : comportement historique inchangé.
    entrainement = logs.iloc[idx_train]
    normaux_train = entrainement[entrainement["est_anomalie"] == 0]
    if fenetres:
        fenetres = fenetres_reference(normaux_train, fenetres)
        regles = combiner_playbooks(
            [calculer_regles(fenetre) for _, fenetre in fenetres])
        print("\nPlaybook MULTI-FENÊTRES (seuils au sens strict) :")
        for n, fenetre in fenetres:
            print(f"  · horizon {n} j : {len(fenetre):,} événements normaux")
    else:
        regles = calculer_regles(normaux_train)

    motifs_train = appliquer_regles(entrainement, regles)
    motifs_test = appliquer_regles(logs.iloc[idx_test], regles)

    print(f"\nPlaybook SIEM appris sur la fenêtre saine "
          f"({len(normaux_train):,} événements normaux) :")
    print(f"  · volume extrême    : écart > {regles['seuil_z_volume']} MAD par action")
    print(f"  · tentatives        : ≥ {regles['seuil_tentatives']} (force brute)")
    print(f"  · IP externe        : plage jamais vue dans la fenêtre saine")
    print(f"  · catalogue sensible: {regles['catalogues_sensibles']}")
    print(f"  · action inattendue : hors {sorted(regles['actions_reference'])}")

    # ---------- Bilan comparatif (train puis test) -----------------------
    print(f"\nSeuil Isolation Forest retenu : {seuil:.3f} (max F1 sur le train).")
    print("\nÉVALUATION SUR LE TRAIN (80 %) — chaque étage puis l'union :")
    rapport("Isolation Forest seul", y_train, scores_train >= seuil)
    rapport("Playbook SIEM seul", y_train, alerte_regles(motifs_train))
    rapport("ENSEMBLE (union)", y_train, (scores_train >= seuil)
            | alerte_regles(motifs_train))
    print("\nÉVALUATION SUR LE TEST (20 %) — événements jamais vus :")
    rapport("Isolation Forest seul", y_test, scores_test >= seuil)
    rapport("Playbook SIEM seul", y_test, alerte_regles(motifs_test))
    rapport("ENSEMBLE (union)", y_test, (scores_test >= seuil)
            | alerte_regles(motifs_test))
    auc_pr = average_precision_score(y_test, scores_test)
    print(f"\nCourbe PR (ensemble, test) : aire = {auc_pr:.3f}")
    print("  (1.0 = séparation parfaite ; ici le playbook noue le score)")

    # ---------- Opportunité d'exploitabilité (quo non -1) ----------------
    # Idéalement la détection doit SURVIVRE à la ré-identification d'un
    # motif : si un seul événement a déclenché une règle, l'alerte est
    # fragile. Note pour la démo : pas de calcul ici, c'est visuel.

    # ---------- Ré-apprentissage final sur 100 % + artefacts -------------
    modele_final = IForest(n_estimators=300, contamination=contamination,
                           random_state=42, n_jobs=-1)
    modele_final.fit(X_std)
    scores = modele_final.decision_function(X_std)
    motifs = appliquer_regles(logs, regles)
    alerte = alerte_regles(motifs)

    joblib.dump(modele_final, os.path.join(repertoire_modele, "isolation_forest.pkl"))
    joblib.dump(normalisateur, os.path.join(repertoire_modele, "scaler.pkl"))
    with open(os.path.join(repertoire_modele, "colonnes.json"), "w",
              encoding="utf-8") as f:
        json.dump({
            "colonnes": colonnes,
            "action": sorted(logs["action"].unique()),
            "table": sorted(logs["table_cible"].unique()),
            "seuil_isolation_forest": seuil,
            "regles_siem": regles,
        }, f, ensure_ascii=False, indent=2)

    logs["score_anomalie"] = scores
    logs["prediction_isoforest"] = (scores >= seuil).astype(int)
    for nom in motifs.columns:
        logs[f"motif_{nom}"] = motifs[nom].astype(int)
    logs["prediction_ensemble"] = alerte.astype(int)
    chemin_scores = os.path.join(racine, "data", "logs_scores.csv")
    logs.to_csv(chemin_scores, index=False, encoding="utf-8")

    print("\nBILAN GLOBAL (modèle final, 100 % des données, union des étages) :")
    rapport("toutes données", y, alerte)
    print(f"\nArtefacts enregistrés dans : {repertoire_modele}/")
    print("  · isolation_forest.pkl   (modèle PyOD IForest pour l'inférence)")
    print("  · scaler.pkl             (normalisation StandardScaler)")
    print("  · colonnes.json          (ordre des colonnes + seuil + playbook)")
    print(f"  · scores détaillés       : {chemin_scores}")


def _parser() -> argparse.Namespace:
    p = argparse.ArgumentParser(description=__doc__.splitlines()[2])
    p.add_argument("--data", default=None,
                   help="CSV des logs (défaut : data/logs_acces_db.csv).")
    p.add_argument("--model-dir", default=None,
                   help="Dossier de sortie des artefacts (défaut : model/).")
    p.add_argument("--fenetres", default=None,
                   help="Horizons de référence séparés par des virgules, "
                        "ex. 7,30 : apprend UN playbook par fenêtre puis les "
                        "fusionne au sens strict (dérive lente).")
    return p.parse_args()


if __name__ == "__main__":
    main()