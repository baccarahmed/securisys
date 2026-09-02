#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
simulate_db_logs.py — Générateur de logs d'accès en base de données
====================================================================
Plateforme de sécurisation d'entreprise — Prototype
Phase 2, Étape 5.

Objectif : produire un jeu de données réaliste de journaux d'accès à la
base « securisys_demo » afin d'entraîner puis de tester un détecteur
d'anomalies (Isolation Forest). Deux populations d'événements :

  * une activité « normale » : connexions sur les horaires de bureau,
    volumes de requêtes modestes, plages d'adresses IP internes ;
  * des « anomalies » injectées, typiques d'un compromission :
    - exfiltration nocturne : EXPORT massif en pleine nuit ;
    - connexion à 2-4 h du matin depuis une IP étrangère ;
    - exfiltration le week-end ;
    - accès transversal à des documents à classification SECRETE par un
      service non habilité ;
    - moissonnage interne : SELECT massif sur les transactions ;
    - force brute : 20+ tentatives de connexion échouées puis succès.

Le fichier généré contient la colonne « est_anomalie » (vérité terrain)
qui permet ensuite de VALIDER qualité de la détection. Ce simulateur est
indépendant de la base de données : aucune connexion PostgreSQL requise.

USAGE :
  python simulate_db_logs.py                      # 90 jours, seed 42
  python simulate_db_logs.py --jours 30 --anomalies 12 --seed 7
  python simulate_db_logs.py --output chemin.csv
"""

from __future__ import annotations

import argparse
import os
import random
import sys
from datetime import datetime, timedelta

import pandas as pd

# ---------------------------------------------------------------------
# Métadonnées du simulé (fidèles au référentiel de la base)
# ---------------------------------------------------------------------
# Employés : (email, service). Les mêmes jetons que dans seed_data.py.
EMPLOYES = [
    ("claire.moreau@entreprise-demo.fr", "RH"),
    ("thomas.lefevre@entreprise-demo.fr", "FINANCES"),
    ("amine.ben-salah@entreprise-demo.fr", "FINANCES"),
    ("lea.durand@entreprise-demo.fr", "INFORMATIQUE"),
    ("hugo.martel@entreprise-demo.fr", "RH"),
    ("sofia.ricci@entreprise-demo.fr", "FINANCES"),
    ("nadia.khayat@entreprise-demo.fr", "DIRECTION"),
]

# Probabilité qu'un employé soit actif un jour donné (journée ouvrée).
PROBA_ACTIF = {
    "RH": 0.90, "FINANCES": 0.96, "INFORMATIQUE": 0.85, "DIRECTION": 0.72,
}
# Le week-end, l'activité chute très fortement.
PROBA_ACTIF_WEEKEND = 0.03

# Taille moyenne (en octets) d'une ligne exportée par table → sert à
# calculer un volume « octets » crédible pour les exports.
OCTETS_PAR_LIGNE = {
    "financial_transactions": 190,
    "sensitive_documents": 24_000,      # PDF / documents
    "users": 150,
    "security_events": 260,
    "documents_secrets": 24_000,        # grille des salaires, etc.
}

# Poids des actions par service (somme non normalisée : logique de choix).
POIDS_ACTIONS = {
    "RH": {("CONNEXION", "-"): 1.0, ("SELECT", "users"): 0.30,
           ("SELECT", "sensitive_documents"): 0.35, ("INSERT", "users"): 0.08,
           ("UPDATE", "users"): 0.08, ("EXPORT", "sensitive_documents"): 0.06},
    "FINANCES": {("CONNEXION", "-"): 1.0, ("SELECT", "financial_transactions"): 0.55,
                 ("INSERT", "financial_transactions"): 0.08, ("UPDATE", "financial_transactions"): 0.08,
                 ("EXPORT", "financial_transactions"): 0.12, ("SELECT", "sensitive_documents"): 0.07},
    "INFORMATIQUE": {("CONNEXION", "-"): 1.0, ("SELECT", "security_events"): 0.30,
                     ("SELECT", "users"): 0.15, ("SELECT", "sensitive_documents"): 0.25,
                     ("UPDATE", "users"): 0.06, ("EXPORT", "security_events"): 0.08},
    "DIRECTION": {("CONNEXION", "-"): 1.0, ("SELECT", "sensitive_documents"): 0.45,
                  ("SELECT", "financial_transactions"): 0.35, ("EXPORT", "sensitive_documents"): 0.05},
}

# Plages d'adresses IP : internes (bureaux) / externes (attaquants).
POOL_IP_INTERNES = ["10.20.30.%d", "192.168.10.%d", "172.16.5.%d"] + ["10.20.31.%d"]
POOL_IP_EXTERNES = ["45.155.205.%d", "185.220.101.%d", "203.0.113.%d"]

# Centre horaire (heure de pic d'activité) par service.
HEURE_PIC = {"RH": 11.0, "FINANCES": 13.5, "INFORMATIQUE": 10.5, "DIRECTION": 10.0}


# ---------------------------------------------------------------------
# Génération de l'activité normale
# ---------------------------------------------------------------------
def action_aleatoire(service: str) -> tuple[str, str]:
    """Tire une (action, table_cible) pondérée par les poids du service."""
    choix = list(POIDS_ACTIONS[service])
    poids = [POIDS_ACTIONS[service][c] for c in choix]
    return random.choices(choix, weights=poids, k=1)[0]


def volume_normal(action: str, table: str) -> tuple[int, int]:
    """
    Retourne (volume_lignes, octets) plausibles pour une action normale.

    Seules les actions d'exportation (EXPORT/DUMP) génèrent des octets ;
    un SELECT affiche sans écrire sur disque.
    """
    if action == "CONNEXION":
        return 0, 0
    if action in ("SELECT",):
        bornes = {"financial_transactions": (1, 150), "sensitive_documents": (1, 12),
                  "users": (1, 40), "security_events": (1, 300),
                  "documents_secrets": (1, 3)}[table]
        return random.randint(*bornes), 0
    if action in ("INSERT", "UPDATE"):
        return random.randint(1, 25), 0
    # EXPORT / DUMP : des lignes, et des octets (= lignes × largeur table)
    bornes = {"financial_transactions": (80, 3500), "sensitive_documents": (1, 15),
              "users": (5, 100), "security_events": (50, 800),
              "documents_secrets": (1, 4)}[table]
    lignes = random.randint(*bornes)
    octets = lignes * OCTETS_PAR_LIGNE.get(table, 500)
    return lignes, octets


def heure_activite(service: str) -> int:
    """Tire une heure de la journée autour du pic du service, bornée 8-19h."""
    heure = int(round(random.gauss(HEURE_PIC[service], 1.8)))
    return max(8, min(19, heure))


def ip_interne() -> str:
    template = random.choice(POOL_IP_INTERNES)
    return template % random.randint(2, 250)


def ouvrir_session(date: datetime, service: str) -> datetime:
    """Détermine l'horodatage de début d'une session (jour ou heure ouvrée)."""
    if date.weekday() >= 5:
        t0, t1 = 9, 14        # activité résiduelle l'après-midi du week-end
    else:
        t0, t1 = 8, 19
    heure = min(t1, max(t0, heure_activite(service)))
    return date.replace(hour=heure, minute=random.randint(0, 59),
                        second=random.randint(0, 59))


def generer_activite_normale(date_debut: datetime, jours: int) -> list[dict]:
    """Construit la chronique des événements « normaux » du référentiel."""
    evenements: list[dict] = []
    for jour_index in range(jours):
        date = date_debut + timedelta(days=jour_index)
        est_weekend = date.weekday() >= 5

        for email, service in EMPLOYES:
            proba = PROBA_ACTIF_WEEKEND if est_weekend else PROBA_ACTIF[service]
            if random.random() > proba:
                continue
            # Une à trois « sessions » par employé actif.
            for _ in range(random.randint(1, 3)):
                horodatage = ouvrir_session(date, service)
                action, table = "CONNEXION", "-"
                vol, octets = 0, 0
                evenements.append(dict(
                    horodatage=horodatage, utilisateur=email, departement=service,
                    action=action, table_cible=table, volume_lignes=vol,
                    octets=octets, adresse_ip=ip_interne(), ip_interne=1,
                    nb_tentatives=1, est_anomalie=0))
                # De 1 à 8 requêtes au sein de la même session.
                for _ in range(random.randint(1, 8)):
                    action, table = action_aleatoire(service)
                    vol, octets = volume_normal(action, table)
                    decalage = timedelta(seconds=random.randint(5, 3000))
                    evenements.append(dict(
                        horodatage=horodatage + decalage, utilisateur=email,
                        departement=service, action=action, table_cible=table,
                        volume_lignes=vol, octets=octets,
                        adresse_ip=evenements[-1]["adresse_ip"], ip_interne=1,
                        nb_tentatives=1, est_anomalie=0))
    return evenements


# ---------------------------------------------------------------------
# Scénarios d'anomalie
# ---------------------------------------------------------------------
def exfiltration_nocturne() -> dict:
    """3 h du matin : EXPORT massif des transactions vers une IP étrangère."""
    date = datetime(2026, 6, 9, 3, 10, random.randint(0, 59))     # mardi
    lignes = random.randint(60_000, 180_000)
    return dict(horodatage=date, utilisateur="thomas.lefevre@entreprise-demo.fr",
                departement="FINANCES", action="DUMP",
                table_cible="financial_transactions", volume_lignes=lignes,
                octets=lignes * OCTETS_PAR_LIGNE["financial_transactions"],
                adresse_ip=POOL_IP_EXTERNES[0] % random.randint(2, 250),
                ip_interne=0, nb_tentatives=1)


def connexion_nocturne_ip_externe() -> dict:
    """Connexion à 2 h 45 depuis une IP suspecte (203.0.113.x)."""
    date = datetime(2026, 6, 4, 2, 45, random.randint(0, 59))      # jeudi
    return dict(horodatage=date,
                utilisateur="amine.ben-salah@entreprise-demo.fr",
                departement="FINANCES", action="CONNEXION", table_cible="-",
                volume_lignes=0, octets=0,
                adresse_ip=POOL_IP_EXTERNES[2] % random.randint(2, 250),
                ip_interne=0, nb_tentatives=1)


def exfil_weekend_documents() -> dict:
    """Dimanche matin : export des documents internes (13 Mo) hors du réseau."""
    date = datetime(2026, 6, 7, 7, 20, random.randint(0, 59))      # dimanche
    lignes = random.randint(60, 300)
    return dict(horodatage=date, utilisateur="hugo.martel@entreprise-demo.fr",
                departement="RH", action="EXPORT",
                table_cible="sensitive_documents", volume_lignes=lignes,
                octets=lignes * OCTETS_PAR_LIGNE["sensitive_documents"],
                adresse_ip=POOL_IP_EXTERNES[1] % random.randint(2, 250),
                ip_interne=0, nb_tentatives=1)


def acces_secret_transverse() -> dict:
    """En pleine journée : service FINANCES lit la grille des salaires (SECRET)."""
    date = datetime(2026, 6, 10, 15, 0, random.randint(0, 59))     # mercredi
    return dict(horodatage=date, utilisateur="thomas.lefevre@entreprise-demo.fr",
                departement="FINANCES", action="SELECT",
                table_cible="documents_secrets", volume_lignes=1, octets=0,
                adresse_ip=ip_interne(), ip_interne=1, nb_tentatives=1)


def moissonnage_interne() -> dict:
    """16 h : SELECT massive (moisson) des transactions, IP interne."""
    date = datetime(2026, 6, 3, 16, 5, random.randint(0, 59))      # mercredi
    lignes = random.randint(80_000, 250_000)
    return dict(horodatage=date, utilisateur="lea.durand@entreprise-demo.fr",
                departement="INFORMATIQUE", action="SELECT",
                table_cible="financial_transactions", volume_lignes=lignes,
                octets=0, adresse_ip=ip_interne(), ip_interne=1, nb_tentatives=1)


def force_brute_puis_succes() -> dict:
    """02 h : une génération de 23 tentatives puis une connexion réussie."""
    date = datetime(2026, 6, 11, 2, 12, random.randint(0, 59))     # jeudi
    return dict(horodatage=date, utilisateur="nadia.khayat@entreprise-demo.fr",
                departement="DIRECTION", action="CONNEXION", table_cible="-",
                volume_lignes=0, octets=0,
                adresse_ip=POOL_IP_EXTERNES[1] % random.randint(2, 250),
                ip_interne=0, nb_tentatives=23)


def dump_users_annuaire() -> dict:
    """02 h du matin : export de l'annuaire complet des employés."""
    date = datetime(2026, 6, 15, 2, 40, random.randint(0, 59))     # lundi
    lignes = random.randint(30_000, 90_000)
    return dict(horodatage=date, utilisateur="sofia.ricci@entreprise-demo.fr",
                departement="FINANCES", action="DUMP", table_cible="users",
                volume_lignes=lignes, octets=lignes * OCTETS_PAR_LIGNE["users"],
                adresse_ip=POOL_IP_EXTERNES[0] % random.randint(2, 250),
                ip_interne=0, nb_tentatives=1)


SCENARIOS_ANOMALIES = [
    exfiltration_nocturne, connexion_nocturne_ip_externe, exfil_weekend_documents,
    acces_secret_transverse, moissonnage_interne, force_brute_puis_succes,
    dump_users_annuaire,
]


# ---------------------------------------------------------------------
# Synthèse
# ---------------------------------------------------------------------
def generer_logs(jours: int = 90, nb_anomalies: int = 18,
                 seed: int = 42) -> pd.DataFrame:
    """Produit le DataFrame complet : normale + anomalies injectées."""
    random.seed(seed)
    date_debut = datetime(2026, 4, 1)      # période de référence (avril→juin)
    evenements = generer_activite_normale(date_debut, jours)

    # Injecte les anomalies en balayant les scénarios (index modulo).
    # Chaque scénario possède une date de référence fixe : les répétitions
    # sont décalées d'une semaine entière (7 jours) pour (a) rester
    # plausibles (même jour de semaine, même horaire) et (b) ne jamais
    # produire deux anomalies au même instant exact (doublons).
    for index in range(nb_anomalies):
        scenario = SCENARIOS_ANOMALIES[index % len(SCENARIOS_ANOMALIES)]
        repetition = index // len(SCENARIOS_ANOMALIES)
        evt = scenario()
        if repetition:
            evt["horodatage"] += timedelta(days=7 * repetition)
        evt["est_anomalie"] = 1
        evenements.append(evt)

    logs = pd.DataFrame(evenements)
    logs = logs.sort_values("horodatage").reset_index(drop=True)
    logs["jour_semaine"] = logs["horodatage"].dt.weekday
    logs["heure"] = logs["horodatage"].dt.hour
    return logs


def parser() -> argparse.Namespace:
    p = argparse.ArgumentParser(description=__doc__.splitlines()[2])
    p.add_argument("--jours", type=int, default=90,
                   help="Nombre de jours d'activité simulée (défaut : 90).")
    p.add_argument("--anomalies", type=int, default=18,
                   help="Nombre d'événements anormaux injectés (défaut : 18).")
    p.add_argument("--seed", type=int, default=42,
                   help="Graine aléatoire pour la reproductibilité (défaut : 42).")
    p.add_argument("--output", default=None,
                   help="Chemin CSV de sortie (défaut : data/logs_acces_db.csv).")
    return p.parse_args()


def main() -> None:
    args = parser()
    try:
        sys.stdout.reconfigure(encoding="utf-8")
        sys.stderr.reconfigure(encoding="utf-8")
    except (AttributeError, ValueError):
        pass

    logs = generer_logs(args.jours, args.anomalies, args.seed)
    # Date de référence alignée sur la période d'activité générée :
    chemin = args.output or os.path.join(
        os.path.dirname(os.path.abspath(__file__)), "data", "logs_acces_db.csv")
    os.makedirs(os.path.dirname(chemin), exist_ok=True)
    logs.to_csv(chemin, index=False, encoding="utf-8")

    nb_normaux = int((logs["est_anomalie"] == 0).sum())
    nb_anom = int((logs["est_anomalie"] == 1).sum())
    print(f"Générés : {len(logs):,} événements sur "
          f"{logs['horodatage'].min():%d/%m} → {logs['horodatage'].max():%d/%m}")
    print(f"  ✓ normaux  : {nb_normaux:,}   ✓ anomalies : {nb_anom}")
    print(f"  ✓ ratio anomalie : {nb_anom / len(logs):.2%}")
    print(f"  ✓ écrit      : {chemin}")
    print("\nExemples d'anomalies injectées :")
    anomalies = logs[logs["est_anomalie"] == 1].head(7)
    for _, lig in anomalies.iterrows():
        print(f"  · {lig['horodatage']:%d/%m %H:%M}  "
              f"{lig['utilisateur'].split('@')[0]:<18} {lig['action']:<6} "
              f"{lig['table_cible']:<24} vol={lig['volume_lignes']:>8,} "
              f"{lig['adresse_ip']}  (ext: {not lig['ip_interne']})")


if __name__ == "__main__":
    main()