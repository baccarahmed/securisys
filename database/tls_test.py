#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
tls_test.py — Exemple de connexion PostgreSQL CHIFFRÉE (TLS) côté client
========================================================================
Plateforme de sécurisation d'entreprise — Prototype
Phase 1, Étape 3.

Ce script se connecte à la base « securisys_demo » en vérifiant :
  1. la validité de la chaîne de certificats (CA de démonstration) ;
  2. l'identité du serveur (CN/SAN = localhost) — mode « verify-full ».

La CA utilisée (docker/tls/ca.crt) est générée par docker/gen_certs.sh.

VARIABLES D'ENVIRONNEMENT / PARAMÈTRES CLI identiques à seed_data.py :
  SECURISYS_DB_HOST / _PORT / _NAME / _USER / _PASSWORD

USAGE :
  python database/tls_test.py                 # vérification complète
  python database/tls_test.py --no-verify     # chiffrement sans valider la CA

NB : le meilleur mode est « verify-full ». Évitez sslmode=prefer/require
en production : ils chiffrent mais ne prouvent pas l'identité du serveur
(risque de MITM).
"""

from __future__ import annotations

import argparse
import os
import sys

REPERTOIRE_RACINE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CHEMIN_CA_DEFAULT = os.path.join(REPERTOIRE_RACINE, "docker", "tls", "ca.crt")


def parser() -> argparse.Namespace:
    """Analyse les arguments de la ligne de commande."""
    p = argparse.ArgumentParser(
        description="Connexion PostgreSQL chiffrée (TLS verify-full) — démonstration."
    )
    p.add_argument("--host", default="localhost")
    p.add_argument("--port", type=int, default=55432)
    p.add_argument("--dbname", default="securisys_demo")
    p.add_argument("--user", default="app_admin")
    p.add_argument("--password", default="mdp_admin_demo")
    p.add_argument("--sslcert-ca", default=CHEMIN_CA_DEFAULT,
                   help="Chemin vers la CA de démonstration (format PEM).")
    g = p.add_mutually_exclusive_group()
    g.add_argument("--no-verify", action="store_true",
                   help="Chiffrement uniquement (sslmode=require, sans valider la CA).")
    g.add_argument("--fake-ca", action="store_true",
                   help="Utilise une CA inconnue -> la connexion DOIT échouer.")
    return p.parse_args()


def main() -> None:
    args = parser()

    try:
        import psycopg2
    except ImportError:
        print("ERREUR : installez psycopg2-binary (pip install -r requirements.txt).",
              file=sys.stderr)
        sys.exit(1)

    # Construction des options SSL selon le mode choisi.
    if args.no_verify:
        options_ssl = {"sslmode": "require"}          # chiffre mais ne vérifie rien
    elif args.fake_ca:
        options_ssl = {"sslmode": "verify-full",
                       "sslrootcert": os.path.join(REPERTOIRE_RACINE,
                                                   "docker", "tls", "ca.key")}
    else:
        options_ssl = {"sslmode": "verify-full",
                       "sslrootcert": args.sslcert_ca}

    options_ssl["ssl_min_protocol_version"] = "TLSv1.2"

    print(f"Connexion à {args.host}:{args.port}/{args.dbname} "
          f"en tant que {args.user} (sslmode={options_ssl['sslmode']}) ...")

    try:
        connexion = psycopg2.connect(
            host=args.host,
            port=args.port,
            dbname=args.dbname,
            user=args.user,
            password=args.password,
            **options_ssl,
        )
    except Exception as exc:                                    # noqa: BLE001
        print(f"\nE-  Connexion REFUSÉE : {exc}", file=sys.stderr)
        print("    C'est le comportement attendu si la CA/le nom ne sont", file=sys.stderr)
        print("    pas vérifiés (ex: --no-verify avec CA inconnue).", file=sys.stderr)
        sys.exit(1)

    with connexion.cursor() as cur:
        # Propre backend de la connexion courante : les colonnes ssl/
        # cipher/version renseignent sur le canal TLS réellement établi.
        cur.execute(
            "SELECT ssl, cipher, version "
            "FROM pg_stat_ssl WHERE pid = pg_backend_pid();"
        )
        ssl, chiffrement, version = cur.fetchone()

    connexion.close()

    print("\n+-- Résultat -------------------------------------------------")
    print(f"    TLS actif        : {'oui' if ssl else 'NON (connexion en clair !)'}")
    print(f"    Protocole        : {version}")
    print(f"    Chiffrement      : {chiffrement}")
    print(f"    Validation serveur: {'verify-full (CA + nom)' if not args.no_verify else 'aucune (require)'}")
    print("+-------------------------------------------------------------") 
    sys.exit(0)


if __name__ == "__main__":
    main()