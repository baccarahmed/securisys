#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
regles_siem.py — Playbook de règles SIEM (1er étage du SOC prototypé)
======================================================================
Plateforme de sécurisation d'entreprise — Prototype
Phase 2, Étape 6.

Complément INDISPENSABLE à Isolation Forest. Comme démontré lors de la
validation des caractéristiques, le forest statistique isole très bien
les anomalies « de masse » (dumps nocturnes, exports week-end) mais reste
aveugle aux attaques « dans les clous » : un SELECT massif étiqueté
SELECT, une lecture de catalogue sensible en pleine journée.

Un centre SOC réel superpose, sur la même chronique :
  1. des modèles statistiques (ici : Isolation Forest) ;
  2. un playbook de règles déterministes apprises sur une fenêtre de
     référence propre et configurées par l'analyste.

Ce module construit ce playbook. Ses règles sont de trois natures,
fidèles à la pratique :
  - APPRISES sur la fenêtre de référence : l'écart-type volumétrique par
    action. La règle « volume_extreme » signale un éventement dont le
    volume (échelle log) s'écarte de PLUS DE five écarts-types robustes
    (MAD) de la médiane habituelle de SON action. Avantage : le seuil
    s'adapte à la taille habituelle des SELECT vs EXPORT vs INSERT.
  - DÉTERMINISTES, simplement configurées (les standards de terrain) :
    « tentatives_multiples » ≥ 5 échecs (OWASP brute-force baseline),
    « ip_externe » = tout flux sortant d'une plage jamais utilisée par un
    poste interne dans la fenêtre de référence ;
  - ISSUES DU RÉFÉRENTIEL DES BIENS (SENSIBILITE_TABLE dans
    features_db_logs.py) : « catalogue_sensible » = accès à une
    classification 4+/5, y compris à heures de bureau ;
  - « action_inattendue » : une action jamais observée sur la fenêtre de
    référence (un catalogue qui disparaît d'un coup = DUMP).

L'union de ces motifs produit un signal « alerte » ; le tout se combine
ensuite au score d'Isolation Forest (cf. detect_anomalies.py).
"""

from __future__ import annotations

import numpy as np
import pandas as pd

from features_db_logs import SENSIBILITE_TABLE

# Paramètre de la règle volumétrique : écart-type robuste maximal toléré.
SEUIL_Z_VOLUME = 5.0
# Seuil basique des tentatives d'authentification (standard OWASP).
SEUIL_TENTATIVES = 5


def calculer_regles(jeu_baseline: pd.DataFrame) -> dict:
    """
    Apprend les seuils du playbook sur la fenêtre de référence saine.

    jeu_baseline : chronique ne comportant QUE de l'activité confirmée
    normale (l'équivalent de « 90 jours sans incident »). Contrat : aucun
    événement anormal ne doit entrer dans cette fenêtre.
    """
    volume_log = np.log1p(jeu_baseline["volume_lignes"].astype(float))
    par_action = volume_log.groupby(jeu_baseline["action"])

    medianes = par_action.median()
    ecarts = par_action.apply(
        lambda s: (s - s.median()).abs().median())      # MAD (robuste)
    ecarts = ecarts.replace(0, np.nan).fillna(0.05)     # jamais de division par 0

    return {
        "med_volume_par_action": medianes.to_dict(),
        "mad_volume_par_action": ecarts.to_dict(),
        "seuil_z_volume": SEUIL_Z_VOLUME,
        "seuil_tentatives": SEUIL_TENTATIVES,
        # Actions observées sur la fenêtre saine — toute autre = inédite.
        "actions_reference": sorted(jeu_baseline["action"].unique()),
        # Catalogues classés 4+/5 dans le registre des biens sensibles.
        "catalogues_sensibles": [t for t, gravite in SENSIBILITE_TABLE.items()
                                 if gravite >= 4],
    }


def appliquer_regles(logs: pd.DataFrame, regles: dict) -> pd.DataFrame:
    """
    Évalue chaque ligne des logs contre le playbook.

    Retourne un DataFrame de motifs booléens (une colonne par règle).
    """
    volume_log = np.log1p(logs["volume_lignes"].astype(float))

    # Écart normalisé par action : (x - médiane) / MAD, borné à +30 pour
    # que Maxima n'écrase pas l'affichage (le bouclage est déjà ≥ seuil).
    med_par_action = logs["action"].map(regles["med_volume_par_action"])
    mad_par_action = logs["action"].map(regles["mad_volume_par_action"])
    z_normalise = ((volume_log - med_par_action.fillna(0.0))
                   / mad_par_action.fillna(1.0)).clip(-30, 30)

    motifs = pd.DataFrame({
        "volume_extreme": z_normalise > regles["seuil_z_volume"],
        "tentatives_multiples": (logs["nb_tentatives"].fillna(1)
                                 >= regles["seuil_tentatives"]),
        "ip_externe": logs["ip_interne"].fillna(1).astype(int) == 0,
        "catalogue_sensible": logs["table_cible"].isin(
            regles["catalogues_sensibles"]),
        "action_inattendue": ~logs["action"].isin(regles["actions_reference"]),
    })
    return motifs


def alerte_regles(motifs: pd.DataFrame) -> pd.Series:
    """Signal unique : VRAI si au moins un motif du playbook est déclenché."""
    return motifs.any(axis=1)