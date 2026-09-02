#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
features_db_logs.py — Ingénierie des caractéristiques pour la détection
========================================================================
Plateforme de sécurisation d'entreprise — Prototype
Phase 2, Étape 6.

Module partagé par « train_isolation_forest.py » (apprentissage) et
« detect_anomalies.py » (inférence). Toute la transformation des logs en
matrice numérique vit ICI afin d'être strictement identique des deux
côtés : entraîner sur des caractéristiques différentes de celles de
l'inférence fausserait silencieusement le modèle.

Les caractéristiques retenues (traductibles en règles SIEM classiques) :
  - heure              : un accès à 3 h du matin ≠ activité de bureau ;
  - est_weekend        : une exfiltration le dimanche est atypique ;
  - dans_horaires      : croisement heure × jour ouvrés ;
  - volume_log         : log1p(volume_lignes) — les dumps massifs ;
  - octets_log         : log1p(octets) — taille réellement exportée ;
  - nb_tentatives_log  : log1p(nb_tentatives) — signal de force brute ;
  - ip_externe         : adresse hors des plages internes 10/8, 192.168/16 ;
  - sensibilite_table  : gravité du catalogue accédé (cf. le registre de
    biens sensibles SENSIBILITE_TABLE) — prior d'analyste, pas une donnée
    apprise ;
  - action_*           : encodage indiciel de l'action (CONNEXION, ...) ;
  - table_*            : encodage indiciel de la table cible.

LIMITE CONNUE d'Isolation Forest (documentée après validation) : seul, il
excelle sur les anomalies « de masse » (dump nocturne, export week-end,
force brute) mais reste aveugle aux anomalies « dans les clous » — un
SELECT massif labelé SELECT, une lecture d'un catalogue sensible à heure
de bureau. C'est une limite du TRANSDUCTEUR statistique, pas un défaut
de données : elle justifie l'architecture en deux étages du prototype
(Isolation Forest + jeu de règles SIEM apprises sur le référentiel),
exactement comme en SOC réel.

Remarque : log1p ⇔ log(1+x) évite log(0) et réduit l'effet des valeurs
extrêmes (un volume de 100 000 vs 200 000 ne doit écraser personne).
"""

from __future__ import annotations

import numpy as np
import pandas as pd

# Registre des « biens sensibles » de l'entreprise : gravité du catalogue
# accédé. Référentiel du risque configuré par l'analyste (l'équivalent
# de la liste des « crown jewels » dans un SIEM), indépendamment des
# données. Une lecture de « documents_secrets » pèse 5/5 alors que les
# catalogues courants pèsent 1-3.
SENSIBILITE_TABLE = {
    "-": 0,
    "security_events": 1,
    "financial_transactions": 2,
    "sensitive_documents": 3,
    "users": 3,                     # annuaire complet = joyau de la couronne
    "documents_secrets": 5,         # grille des salaires, décisions ...
}


def construire_dataframe(logs: pd.DataFrame,
                         colonnes_action: list[str] | None = None,
                         colonnes_table: list[str] | None = None
                         ) -> pd.DataFrame:
    """
    Transforme un DataFrame de logs en DataFrame de caractéristiques
    dont les colonnes sont nommées (essentiel pour l'alignement).
    """
    if colonnes_action is None:
        colonnes_action = sorted(logs["action"].unique())
    if colonnes_table is None:
        colonnes_table = sorted(logs["table_cible"].unique())

    heure = pd.DatetimeIndex(pd.to_datetime(logs["horodatage"]))
    volume = logs["volume_lignes"].fillna(0).astype(float)
    octets = logs["octets"].fillna(0).astype(float)

    # Caractéristiques de base (le système compte, jamais nul).
    base = pd.DataFrame({
        "heure": heure.hour,
        "est_weekend": (heure.weekday >= 5).astype(int),
        # Heures « de bureau » : lundi→vendredi, 8 h → 19 h.
        "dans_horaires": ((heure.hour >= 8) & (heure.hour <= 19)
                          & (heure.weekday < 5)).astype(int),
        "volume_log": np.log1p(volume),
        "octets_log": np.log1p(octets),
        "nb_tentatives_log": np.log1p(logs["nb_tentatives"].fillna(1)),
        # ip_interne=0 ⇔ ip_externe=1 (les adresses internes sont marquées 1).
        "ip_externe": 1 - logs["ip_interne"].fillna(1).astype(int),
        "sensibilite_table": logs["table_cible"].map(SENSIBILITE_TABLE)
                                      .fillna(1).astype(float),
    })

    # Encodage indiciel de l'action — les mêmes colonnes qu'à l'entraînement.
    indiciels_action = pd.DataFrame(
        0, index=logs.index, columns=[f"action_{c}" for c in colonnes_action])
    for c in colonnes_action:
        indiciels_action.loc[logs["action"] == c, f"action_{c}"] = 1

    # Encodage indiciel de la table cible.
    indiciels_table = pd.DataFrame(
        0, index=logs.index, columns=[f"table_{t}" for t in colonnes_table])
    for t in colonnes_table:
        indiciels_table.loc[logs["table_cible"] == t, f"table_{t}"] = 1

    return pd.concat([base, indiciels_action, indiciels_table], axis=1).astype(float)


def construire_matrice(logs: pd.DataFrame,
                       colonnes_action: list[str] | None = None,
                       colonnes_table: list[str] | None = None
                       ) -> tuple[np.ndarray, list[str]]:
    """
    Variante numpy de construire_dataframe : retourne (X, noms_colonnes).
    Noms d'ordres indispensables à conserver au moment de l'apprentissage.
    """
    df = construire_dataframe(logs, colonnes_action, colonnes_table)
    return df.to_numpy(), list(df.columns)


def aligner_sur_modele(logs: pd.DataFrame,
                       colonnes_reference: list[str],
                       colonnes_action_train: list[str],
                       colonnes_table_train: list[str]) -> np.ndarray:
    """
    Ré-aligne une nouvelle matrice sur l'ordre exact des colonnes du
    modèle entraîné. Toute colonne inédite (action ou table jamais vue à
    l'apprentissage) est remise à 0 plutôt que de décaler les colonnes —
    sinon chaque caractéristique « parlerait » au mauvais neurone.
    """
    df = construire_dataframe(logs, colonnes_action_train, colonnes_table_train)
    return df.reindex(columns=colonnes_reference, fill_value=0.0).to_numpy()