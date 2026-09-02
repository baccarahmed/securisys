#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
mesures.py — Calculs purs du tableau de bord (C1)
==================================================
Extrait de dashboard/app.py les calculs STRICTEMENT DÉTERMINISTES et
indépendants de Streamlit, pour les rendre testables unitairement.

Pure : pas d'I/O, pas de `st.*`, uniquement DataFrames in → scalaires.
"""

from __future__ import annotations

import pandas as pd


def nb_alertes_lot(lot: pd.DataFrame | None) -> int:
    """Nombre d'alertes (alerte_ensemble == 1) dans le lot frais."""
    if lot is None or lot.empty or "alerte_ensemble" not in lot.columns:
        return 0
    return int((lot["alerte_ensemble"] == 1).sum())


def nb_isolations(lot: pd.DataFrame | None) -> int:
    """Nombre de détections Isolation Forest dans le lot."""
    if lot is None or lot.empty or "detection_isolation_forest" not in lot.columns:
        return 0
    return int(lot["detection_isolation_forest"].sum())


def nb_playbook(lot: pd.DataFrame | None) -> int:
    """Nombre de lignes déclenchées par AU MOINS UN motif du playbook."""
    motifs = ["motif_volume_extreme", "motif_tentatives_multiples",
              "motif_ip_externe", "motif_catalogue_sensible",
              "motif_action_inattendue"]
    if lot is None or lot.empty:
        return 0
    motifs = [m for m in motifs if m in lot.columns]
    if not motifs:
        return 0
    return int(lot[motifs].any(axis=1).sum())


def nb_hameconnages_detectes(verdicts: pd.DataFrame | None,
                             colonne_verdict: str = "verdict",
                             valeur: str = "HAMEÇONNAGE") -> int:
    """Nombre de courriels classés comme hameçonnage (bloqués)."""
    if verdicts is None or verdicts.empty or colonne_verdict not in verdicts.columns:
        return 0
    return int((verdicts[colonne_verdict] == valeur).sum())


def nb_attaques_reelles(verdicts: pd.DataFrame | None,
                        colonne_label: str = "label_phishing",
                        valeur: int = 1) -> int:
    """Nombre d'attaques réellement présentes dans le corpus (étiquette)."""
    if verdicts is None or verdicts.empty or colonne_label not in verdicts.columns:
        return 0
    return int((verdicts[colonne_label].astype(int) == valeur).sum())


def rappel(verdicts: pd.DataFrame | None, colonne_verdict: str = "verdict",
           valeur_verdict: str = "HAMEÇONNAGE",
           colonne_label: str = "label_phishing", valeur_label: int = 1) -> float:
    """
    Rappel = hameçonnages détectés / attaques réelles.
    Retourne une fraction (0..1) ; 0.0 si aucune attaque réelle.
    """
    detectes = nb_hameconnages_detectes(verdicts, colonne_verdict, valeur_verdict)
    reels = nb_attaques_reelles(verdicts, colonne_label, valeur_label)
    return detectes / reels if reels else 0.0
