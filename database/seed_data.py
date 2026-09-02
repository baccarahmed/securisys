#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
seed_data.py — Génération des données de démonstration
=======================================================
Plateforme de sécurisation d'entreprise — Prototype
Phase 1, Étape 1.

Ce script peuple la base « securisys_demo » avec des données
VOLONTAIREMENT FICTIVES (aucune donnée personnelle réelle) :
  - 7 utilisateurs répartis sur 4 départements ;
  - ~16 transactions financières (statuts variés) ;
  - ~12 documents sensibles (4 niveaux de classification) ;
  - quelques événements de sécurité.

Toutes les valeurs (noms, emails, IBAN, montants, dates) sont générées
localement et aléatoirement : elles ne correspondent à personne.

IMPORTANT — rôle de connexion :
Le script se connecte avec le rôle « app_admin », car le chargement de
données est une opération d'administration. Les politiques RLS de ce
rôle étant permissives (pol_*_admin : FOR ALL USING(TRUE)), l'écriture
fonctionne malgré la clause FORCE ROW LEVEL SECURITY. Les rôles
applicatifs (app_lecteur, app_editeur, ...) verront, eux, uniquement
les lignes autorisées par leur propre politique (cloisonnement).

VARIABLES D'ENVIRONNEMENT (optionnelles, alternativement paramètres CLI) :
  SECURISYS_DB_HOST        (défaut : localhost)
  SECURISYS_DB_PORT        (défaut : 55432)
  SECURISYS_DB_NAME        (défaut : securisys_demo)
  SECURISYS_DB_USER        (défaut : app_admin)
  SECURISYS_DB_PASSWORD    (défaut : mdp_admin_demo)
  SECURISYS_DB_SSLMODE     (défaut : verify-full)
  SECURISYS_DB_SSLROOTCERT (défaut : docker/tls/ca.crt)

USAGE :
  python seed_data.py                # insère les données de test
  python seed_data.py --reset        # purge la table puis réinsère
  python seed_data.py --seed 42      # graine aléatoire (reproductible)

Pré-requis :
  - PostgreSQL démarré (ex : docker compose up -d db) ;
  - database/schema.sql puis database/access_control.sql exécutés.
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import os
import random
import sys

RACINE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CA_TLS = os.path.join(RACINE, "docker", "tls", "ca.crt")

# ---------------------------------------------------------------------
# Date de référence (déterminisme du seed)
# ---------------------------------------------------------------------
# Toutes les dates relatives du seed sont calculées depuis CE repère fixe
# → le rejeu est reproductible au jour près (au lieu de dépendre de
# « aujourd'hui », qui faisait varier les tests selon la date d'exécution).
# Surcharge :  $env:SECURISYS_DB_DATE_REFERENCE = "2026-04-01"
DATE_REFERENCE = dt.date.fromisoformat(
    os.environ.get("SECURISYS_DB_DATE_REFERENCE", "2026-04-01"))


def date_reference_utc() -> dt.datetime:
    """Repère temporel du seed (naissance du socle démo, UTC)."""
    return dt.datetime(DATE_REFERENCE.year, DATE_REFERENCE.month,
                       DATE_REFERENCE.day, tzinfo=dt.timezone.utc)

# ---------------------------------------------------------------------
# Configuration par défaut (surchargée par variables d'environnement
# puis par les paramètres de la ligne de commande)
# ---------------------------------------------------------------------
DEFAULTS = {
    "host": "localhost",
    "port": 55432,
    "dbname": "securisys_demo",
    "user": "app_admin",
    "password": "mdp_admin_demo",
}

ENV_MAP = {
    "host": "SECURISYS_DB_HOST",
    "port": "SECURISYS_DB_PORT",
    "dbname": "SECURISYS_DB_NAME",
    "user": "SECURISYS_DB_USER",
    "password": "SECURISYS_DB_PASSWORD",
}


def parser() -> argparse.Namespace:
    """Construit et analyse les arguments de la ligne de commande."""
    p = argparse.ArgumentParser(
        description="Génère les données de démonstration de la base securisys_demo."
    )
    p.add_argument("--reset", action="store_true",
                   help="Supprime les données existantes avant d'insérer (purge).")
    p.add_argument("--seed", type=int, default=42,
                   help="Graine aléatoire pour des données reproductibles (défaut : 42).")
    for cle in DEFAULTS:
        p.add_argument(f"--{cle}")
    return p.parse_args()


def configuration(args: argparse.Namespace) -> dict:
    """Priorité : ligne de commande > environnement > valeurs par défaut."""
    cfg = dict(DEFAULTS)
    for cle in cfg:
        if getattr(args, cle) is not None:          # option CLI
            cfg[cle] = getattr(args, cle)
        elif os.environ.get(ENV_MAP[cle]):          # variable d'env
            cfg[cle] = os.environ[ENV_MAP[cle]]
    cfg["port"] = int(cfg["port"])
    return cfg


# ---------------------------------------------------------------------
# Générateurs de valeurs réalistes (et valides)
# ---------------------------------------------------------------------

def generer_iban() -> str:
    """
    Génère un IBAN français FR totalement valide (checksum mod 97).

    Structure FR : "FR" + 2 chiffres de contrôle + BBAN (23 chiffres).
    Le BBAN est composé de : code banque (5), guichet (5), compte (11),
    clé RIB (2). La clé RIB est calculée mod 97 ; le checksum IBAN aussi.
    """
    banque  = f"{random.randint(10_000, 99_999):05d}"
    guichet = f"{random.randint(10_000, 99_999):05d}"
    compte  = "".join(random.choices("0123456789", k=11))

    # Clé RIB : 97 - (BBAN avec "00" en suffixe) mod 97
    cle_rib = 97 - (int(banque + guichet + compte + "00") % 97)

    bban = banque + guichet + compte + f"{cle_rib:02d}"

    # Checksum IBAN : conversion "FR" -> "1527" (F=15, R=27), suffixe "00"
    checksum = 98 - (int(bban + "1527" + "00") % 97)
    iban = "FR" + f"{checksum:02d}" + bban

    # Auto-vérification : un IBAN valide donne toujours un reste de 1
    assert (int(bban + "1527" + f"{checksum:02d}") % 97) == 1
    return iban


def generer_reference(i: int) -> str:
    """Référence de transaction au format métier réaliste (année fixe = seed)."""
    return f"TXN-{DATE_REFERENCE.year}-{i:04d}"


def hash_document(nom: str, taille: int, email: str, date_iso: str) -> str:
    """Empreinte SHA-256 déterministe d'un document (intégrité — Phase 3)."""
    brut = f"{nom}|{taille}|{email}|{date_iso}"
    return hashlib.sha256(brut.encode("utf-8")).hexdigest()


# ---------------------------------------------------------------------
# Jeu de données de démonstration
# ---------------------------------------------------------------------

# (nom_complet, poste, departement, date_embauche, niveau_sensibilite)
PROFILS_UTILISATEURS = [
    ("Claire Moreau",      "Directrice des Ressources Humaines", "RH",         "2018-03-12", 2),
    ("Thomas Lefevre",     "Directeur Financier",                "FINANCES",    "2019-01-07", 3),
    ("Amine Ben Salah",    "Analyste Finances",                  "FINANCES",    "2021-09-20", 1),
    ("Lea Durand",         "Administratrice de base de données", "INFORMATIQUE","2020-05-04", 3),
    ("Hugo Martel",        "Chargé de recrutement",              "RH",          "2022-11-08", 1),
    ("Sofia Ricci",        "Comptable",                          "FINANCES",    "2023-02-13", 2),
    ("Nadia Khayat",       "Assistante de direction",            "DIRECTION",   "2017-06-19", 2),
]

# (utilisateur, description, classification, departement)
PROFIL_DOCUMENTS = [
    ("Claire Moreau",   "charte_groupe.pdf",          "PUBLIC",      "RH"),
    ("Thomas Lefevre",  "budget_2026_previsionnel.xlsx","CONFIDENTIEL","FINANCES"),
    ("Amine Ben Salah", "analyse_risque_treso.docx",   "INTERNE",     "FINANCES"),
    ("Lea Durand",      "plan_reprise_activite.pdf",   "CONFIDENTIEL","INFORMATIQUE"),
    ("Hugo Martel",     "fiche_poste_analyste.pdf",    "INTERNE",     "RH"),
    ("Sofia Ricci",     "declaration_tva_mars.xlsx",   "INTERNE",     "FINANCES"),
    ("Nadia Khayat",    "contrat_fournisseur_2026.pdf","CONFIDENTIEL","DIRECTION"),
    ("Claire Moreau",   "grille_salaires_2026.xlsx",   "SECRET",      "RH"),
    ("Thomas Lefevre",  "tableau_paiements_CE.xlsx",   "CONFIDENTIEL","FINANCES"),
    ("Lea Durand",      "journal_applications_users.csv","INTERNE",   "INFORMATIQUE"),
    ("Sofia Ricci",     "rapport_paie_decembre.pdf",   "CONFIDENTIEL","FINANCES"),
    ("Nadia Khayat",    "organigramme_groupe.pdf",     "PUBLIC",      "DIRECTION"),
]

# (type, description) pour le journal d'événements
PROFIL_EVENEMENTS = [
    ("CONNEXION",        "Connexion réussie depuis le poste de travail"),
    ("CONNEXION",        "Échec de connexion (mot de passe invalide)"),
    ("ACCES_DOCUMENT",   "Lecture d'un document classifié"),
    ("TRANSACTION",      "Enregistrement d'un virement"),
    ("ACCES_DOCUMENT",   "Tentative d'accès à un document hors périmètre (bloqué)"),
]


# ---------------------------------------------------------------------
# Fonctions d'insertion
# ---------------------------------------------------------------------

def inserer_utilisateurs(connexion) -> dict:
    """
    Insère les utilisateurs fictifs et retourne le mapping email -> id.
    Les mots de passe applicatifs sont hors périmètre : la table users
    ne stocke aucun secret.
    """
    cur = connexion.cursor()
    mapping = {}
    for nom, poste, dept, embauche, niv in PROFILS_UTILISATEURS:
        email = nom.lower().replace(" ", ".") + "@entreprise-demo.fr"
        derniere_connexion = date_reference_utc() - dt.timedelta(
            days=random.randint(0, 9),
            hours=random.randint(1, 23),
        )
        cur.execute(
            """
            INSERT INTO users (nom_complet, email, poste, departement,
                               date_embauche, niveau_sensibilite,
                               derniere_connexion)
            VALUES (%s, %s, %s, %s, %s, %s, %s)
            RETURNING id
            """,
            (nom, email, poste, dept, embauche, niv, derniere_connexion),
        )
        mapping[email] = cur.fetchone()[0]
    connexion.commit()
    return mapping


def inserer_transactions(connexion, ids_par_email: dict) -> int:
    """
    Insère ~16 transactions : l'essentiel pour le département FINANCES
    (BTC, comptable, analyste) + quelques cas RH/DIRECTION.
    """
    types_disponibles = ["VIRAT", "VIR_SEPA", "FACTURE_FOURNISSEUR",
                         "PAIEMENT", "REMBOURSEMENT"]
    statuts_disponibles = ["BROUILLON", "BROUILLON", "COMPLETEE",
                           "COMPLETEE", "COMPLETEE", "REJETEE", "SIGNALEE"]

    # (email_responsable, nombre de transactions)
    plan = [
        ("thomas.lefevre@entreprise-demo.fr", 5),
        ("sofia.ricci@entreprise-demo.fr",    4),
        ("amine.ben.salah@entreprise-demo.fr", 3),
        ("hugo.martel@entreprise-demo.fr",    2),
        ("nadia.khayat@entreprise-demo.fr",   2),
    ]

    cur = connexion.cursor()
    compteur = 0
    for email, nombre in plan:
        dept = dict((p[0].lower().replace(" ", ".") + "@entreprise-demo.fr", p[2])
                    for p in PROFILS_UTILISATEURS)[email]
        for _ in range(nombre):
            compteur += 1
            cur.execute(
                """
                INSERT INTO financial_transactions
                    (reference, utilisateur_id, departement, type_operation,
                     montant, devise, iban_beneficiaire, statut)
                VALUES (%s, %s, %s, %s, %s, 'EUR', %s, %s)
                """,
                (
                    generer_reference(compteur),
                    ids_par_email[email],
                    dept,
                    random.choice(types_disponibles),
                    round(random.uniform(150.00, 68_000.00), 2),
                    generer_iban(),
                    random.choice(statuts_disponibles),
                ),
            )
    connexion.commit()
    return compteur


def inserer_documents(connexion, ids_par_email: dict) -> int:
    """
    Insère les documents classifiés (propriétaire = auteur du profil).
    L'empreinte hash_sha256 est calculée localement : déterministe.
    """
    cur = connexion.cursor()
    for email, nom, classification, dept in PROFIL_DOCUMENTS:
        email_normalise = email.lower().replace(" ", ".") + "@entreprise-demo.fr"
        proprietaire = ids_par_email[email_normalise]
        taille = random.randint(20_000, 3_500_000)
        date_creation = date_reference_utc() - dt.timedelta(days=random.randint(30, 400))
        empreinte = hash_document(
            nom, taille, email_normalise, date_creation.isoformat()
        )
        cur.execute(
            """
            INSERT INTO sensitive_documents
                (utilisateur_proprietaire, departement, nom_fichier,
                 classification, taille_octets, hash_sha256, date_creation)
            VALUES (%s, %s, %s, %s, %s, %s, %s)
            """,
            (proprietaire, dept, nom, classification, taille, empreinte,
             date_creation),
        )
    connexion.commit()
    return len(PROFIL_DOCUMENTS)


def inserer_evenements(connexion, ids_par_email: dict) -> int:
    """
    Insère quelques événements de sécurité. La colonne hash_sha256 reste
    NULL ici : elle sera alimentée par la chaîne de hachage (Phase 3).
    """
    cur = connexion.cursor()
    emails = list(ids_par_email.keys())
    for _ in range(12):
        type_evt, description = random.choice(PROFIL_EVENEMENTS)
        utilisateur = random.choice(emails)
        gravite = random.randint(1, 4)
        horodatage = date_reference_utc() - dt.timedelta(
            days=random.randint(0, 7),
            hours=random.randint(0, 23),
        )
        cur.execute(
            """
            INSERT INTO security_events
                (horodatage, type_evenement, utilisateur_id, description, gravite)
            VALUES (%s, %s, %s, %s, %s)
            """,
            (horodatage, type_evt, ids_par_email[utilisateur],
             description, gravite),
        )
    connexion.commit()
    return 12


def purger_toutes_les_tables(connexion) -> None:
    """
    Vide les tables dans l'ordre inverse des dépendances (FK) :
    événements -> documents -> transactions -> utilisateurs.

    Puis remet à zéro les séquences des colonnes IDENTITY pour que les
    identifiants repartent de 1 (démo reproductible). Le rôle app_admin
    possède des politiques permissives : les DELETE sont donc autorisés
    malgré la RLS forcée.
    """
    cur = connexion.cursor()
    ordre_deletion = [
        "security_events",
        "sensitive_documents",
        "financial_transactions",
        "users",
    ]
    for table in ordre_deletion:
        cur.execute(f"DELETE FROM {table}")

    # Remise à zéro des séquences identity (setval nécessite UPDATE/USAGE
    # sur la séquence : app_admin les possède via GRANT ALL).
    for table in ordre_deletion:
        cur.execute("SELECT pg_get_serial_sequence('public.%s', 'id')" % table)
        sequence = cur.fetchone()[0]
        if sequence:
            cur.execute("SELECT setval(%s, 1, false)", (sequence,))

    connexion.commit()
    print("   [reset] Tables purgées et séquences remises à zéro.")


# ---------------------------------------------------------------------
# Point d'entrée principal
# ---------------------------------------------------------------------

def main() -> None:
    args = parser()
    cfg = configuration(args)
    random.seed(args.seed)

    # Console Windows par défaut en cp1252 : forçons UTF-8 (affichage des
    # accents sans crash).
    try:
        sys.stdout.reconfigure(encoding="utf-8")
        sys.stderr.reconfigure(encoding="utf-8")
    except (AttributeError, ValueError):
        pass

    try:
        import psycopg2
    except ImportError as exc:
        print("ERREUR : le module psycopg2 est requis.\n"
              "Installez-le :  pip install psycopg2-binary",
              file=sys.stderr)
        sys.exit(1)

    print(f"Connexion à {cfg['host']}:{cfg['port']}/{cfg['dbname']} "
          f"en tant que {cfg['user']} ...")

    try:
        connexion = psycopg2.connect(
            host=cfg["host"],
            port=cfg["port"],
            dbname=cfg["dbname"],
            user=cfg["user"],
            password=cfg["password"],
            sslmode=os.environ.get("SECURISYS_DB_SSLMODE", "verify-full"),
            sslrootcert=os.environ.get("SECURISYS_DB_SSLROOTCERT", CA_TLS),
        )
    except psycopg2.OperationalError as exc:
        print(f"ERREUR de connexion : {exc}\n"
              "Vérifiez que PostgreSQL est démarré et relancez le seed.",
              file=sys.stderr)
        sys.exit(1)

    try:
        if args.reset:
            purger_toutes_les_tables(connexion)

        print("   [1/4] Insertion des utilisateurs ...")
        ids_par_email = inserer_utilisateurs(connexion)

        print("   [2/4] Insertion des transactions financières ...")
        nb_transactions = inserer_transactions(connexion, ids_par_email)

        print("   [3/4] Insertion des documents sensibles ...")
        nb_documents = inserer_documents(connexion, ids_par_email)

        print("   [4/4] Insertion des événements de sécurité ...")
        nb_evenements = inserer_evenements(connexion, ids_par_email)

        # Récapitulatif
        cur = connexion.cursor()
        for table in ("users", "financial_transactions",
                      "sensitive_documents", "security_events"):
            cur.execute(f"SELECT count(*) FROM {table}")
            print(f"   > {table:<25}: {cur.fetchone()[0]} lignes")

        print()
        print("Chargement terminé avec succès.")
        print("Pour vérifier le cloisonnement RLS, connectez-vous en tant")
        print("que lecteur, puis exécutez :")
        print()
        print("  SET app.utilisateur_id = '2';")   # Thomas Lefevre (FINANCES)
        print("  SET app.departement    = 'FINANCES';")
        print("  SELECT id, nom_complet, departement FROM users;")
        connexion.close()
    except Exception as exc:
        connexion.rollback()
        print(f"ERREUR pendant le chargement : {exc}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()