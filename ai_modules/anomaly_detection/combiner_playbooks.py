#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
combiner_playbooks.py — Fusion de playbooks SIEM appris sur plusieurs
fenêtres de référence (hebdo, mensuelle…)
=====================================================================
Plateforme de sécurisation d'entreprise — Prototype
Piste d'évolution 3 : une dérive lente du trafic rend vite aveugle un
playbook à fenêtre unique (« janitor » qui finit par trouver normal ce
qu'il a, lui-même, normalisé). La parade SOC : référencer PLUSIEURS
horizons.

Chaque horizon (7 jours, 30 jours…) apprend ses seuils SANS les attaques
(les fenêtres sont saines) ; le combinateur fusionne ces playbooks avec
une sémantique STRICTE, volontairement alignée sur l'analyse de risque :

  · volumes      : on retient, par action, la référence la PLUS SÉVÈRE
                   (médiane et dispersion minimales) → un écart aux yeux
                   de N'IMPORTE quelle fenêtre déclenche ;
  · actions      : une action n'est « de confiance » que si TOUTES les
                   fenêtres l'ont vue (intersection) ;
  · catalogues   : un catalogue sensible pour UNE fenêtre le reste pour
                   toutes (union) ;
  · seuils métier: le seuil de tentatives le plus strict, le z de volume
                   le plus exigeant.

C'est l'inverse exact d'une fusion « tolérante » (max de volumes) qui,
elle, laisserait s'installer l'attaque lente. Le module reste PURE*
(sans base) et se teste unitairement.
"""

from __future__ import annotations

import pandas as pd


def fenetres_reference(jeu_sain: pd.DataFrame,
                       jours: list[int]) -> list[tuple[int, pd.DataFrame]]:
    """
    Découpe une chronique saine en horizons glissants de N jours.
    Retour [(jours, fenêtre)] — les fenêtres vides sont écartées.
    """
    horodatage = pd.to_datetime(jeu_sain["horodatage"])
    fin = horodatage.max()
    decoupes = []
    for n in sorted(jours):
        if n < 1:
            raise ValueError("Chaque fenêtre doit faire ≥ 1 jour.")
        fenetre = jeu_sain[horodatage > (fin - pd.Timedelta(days=n))]
        if len(fenetre):
            decoupes.append((n, fenetre.reset_index(drop=True)))
    if not decoupes:
        raise ValueError("Aucune fenêtre de référence exploitable.")
    return decoupes


def combiner_playbooks(playbooks: list[dict]) -> dict:
    """
    Fusion STRICTE de playbooks (structure de regles_siem.calculer_regles).
    La sémantique est détaillée dans l'en-tête du module.
    """
    if not playbooks:
        raise ValueError("Au moins un playbook doit être fourni.")
    if len(playbooks) == 1:
        return playbooks[0]

    med = pd.concat([pd.Series(p["med_volume_par_action"])
                     for p in playbooks], axis=1).min(axis=1)
    mad = pd.concat([pd.Series(p["mad_volume_par_action"])
                     for p in playbooks], axis=1).min(axis=1)

    actions_communes = set(playbooks[0]["actions_reference"])
    for p in playbooks[1:]:
        actions_communes &= set(p["actions_reference"])

    catalogues = set()
    for p in playbooks:
        catalogues |= set(p["catalogues_sensibles"])

    return {
        "med_volume_par_action": med.dropna().to_dict(),
        "mad_volume_par_action": mad.dropna().to_dict(),
        "seuil_z_volume": max(p["seuil_z_volume"] for p in playbooks),
        "seuil_tentatives": min(p["seuil_tentatives"]
                                for p in playbooks),
        "actions_reference": sorted(actions_communes),
        "catalogues_sensibles": sorted(catalogues),
    }