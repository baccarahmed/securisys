#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
mfa_totp.py — Authentification à deux facteurs TOTP (accès admin à la BD)
=========================================================================
Plateforme de sécurisation d'entreprise — Prototype
Phase 1, Étape 4.

Objectif : ajouter un second facteur (« quelque chose que l'on possède »)
à la connexion du rôle administrateur vers PostgreSQL. Même si le mot de
passe fuite, un attaquant ne peut pas se connecter sans le code à 6
chiffres généré toutes les 30 s par l'application d'authentification
(Google Authenticator, Authy, ...).

Ce module fournit :
  - la génération d'un secret TOTP et de son URI de provisionnement ;
  - l'affichage d'un QR code (pour lier l'application mobile) ;
  - la vérification d'un code à 6 chiffres (avec tolérance d'horloge) ;
  - une fonction « garde-fou » qui n'ouvre la connexion à la base qu'après
    un code TOTP valide (protection de l'accès admin).

Concepts TOTP (RFC 6238) : une fonction de hachage HMAC-SHA1 sur un
compteur temps (epoch // 30 secondes) ; le secret est encodé en Base32.
Le module utilise la bibliothèque standard du marché : « pyotp ».

USAGE :
  python auth/mfa_totp.py --demo          # auto-test sans interaction
  python auth/mfa_totp.py --init          # crée le secret admin + QR code
  python auth/mfa_totp.py --test 123456   # vérifie un code saisi
  python auth/mfa_totp.py --guard         # connexion BD protégée (prompt)
  python auth/mfa_totp.py --guard --code 123456   # idem, code fourni
"""

from __future__ import annotations

import argparse
import getpass
import os
import sys
import time

# ---------------------------------------------------------------------
# Constantes
# ---------------------------------------------------------------------
REPERTOIRE_MODULE = os.path.dirname(os.path.abspath(__file__))
FICHIER_SECRET = os.path.join(REPERTOIRE_MODULE, ".admin_totp.secret")
EMETTEUR_PAR_DEFAUT = "Securisys-Demo"
COMPTE_PAR_DEFAUT = "admin@securisys"   # identité affichée par l'app d'auth

# === Configuration PostgreSQL : déport vers securisys.db_config (DRY) ===
# Anciennement codée en dur (CONFIG_PAR_DEFAUT + ENV_MAP) avec mot de
# passe démo hardcodé. On utilise désormais le garde centralisé, qui
# refuse les mots de passe par défaut si SECURISYS_ENV ∉ demo.
from securisys.db_config import (  # noqa: E402
    DEFAUTS,
    ENV_MAP,
    configuration,
    connexion_role,
    _mot_de_passe_role,
)

CONFIG_PAR_DEFAUT: dict = {
    "host": DEFAUTS["host"],
    "port": DEFAUTS["port"],
    "dbname": DEFAUTS["dbname"],
    "user": "app_admin",
    # password = résolution par garde (variable d'env > garde)
    "password": None,
}


# ---------------------------------------------------------------------
# Primitives TOTP (via pyotp — bibliothèque de référence)
# ---------------------------------------------------------------------

def generer_secret(nb_octets: int = 20) -> str:
    """
    Génère un secret aléatoire encodé en Base32 (RFC 4648).

    nb_octets contrôle l'entropie (20 octets = 160 bits, valeur standard
    pour HMAC-SHA1). Retour de type str, prêt pour une URI otpauth.
    """
    import base64
    import secrets
    octets = secrets.token_bytes(nb_octets)
    secret = base64.b32encode(octets).decode("ascii")
    return secret


def uri_provisionnement(secret: str,
                        compte: str = COMPTE_PAR_DEFAUT,
                        emetteur: str = EMETTEUR_PAR_DEFAUT) -> str:
    """Construit l'URI « otpauth:// » que l'application mobile consomme."""
    import pyotp
    return pyotp.TOTP(secret).provisioning_uri(name=compte, issuer_name=emetteur)


def code_courant(secret: str, delai: int = 30) -> str:
    """Code TOTP à 6 chiffres valable maintenant (utile pour les tests)."""
    import pyotp
    return pyotp.TOTP(secret, interval=delai).now()


def verifier_code(secret: str, code: str, tolerances_30s: int = 1) -> bool:
    """
    Vérifie un code à 6 chiffres avec une fenêtre de tolérance d'horloge.

    « tolerances_30s = 1 » accepte le code courant ainsi que le précédent
    et le suivant (l'horloge du téléphone peut dériver de ±30 s). Le démon
    accepte un gain : chaque code vérifié élargit légèrement la tolérance,
    un atout sans importance pour un prototype.
    """
    import pyotp
    totp = pyotp.TOTP(secret)
    return totp.verify(code, valid_window=tolerances_30s)


def afficher_qr_ascii(uri: str) -> None:
    """
    Affiche l'URI de provisionnement sous forme de QR code ASCII dans le
    terminal, afin de scanner ce QR avec une application TOTP mobile.
    """
    try:
        import qrcode
    except ImportError:
        print("   (module 'qrcode' absent : installez-le pour l'affichage "
              "du QR code ; l'URI reste utilisable manuellement.)")
        print(f"   URI : {uri}")
        return
    qr = qrcode.QRCode(border=1)
    qr.add_data(uri)
    qr.make(fit=True)
    qr.print_ascii(invert=True)


# ---------------------------------------------------------------------
# Persistance du secret (démonstration uniquement)
# ---------------------------------------------------------------------

def secret_vers_fichier(secret: str, chemin: str = FICHIER_SECRET) -> None:
    """
    Enregistre le secret admin dans un fichier local.

    NB : le secret est une donnée très sensible. Ce stockage est le plus
    simple possible pour la démonstration ; en production, il ira dans un
    coffre-fort / variable d'environnement sécurisée, jamais en clair dans
    le dépôt.
    """
    with open(chemin, "w", encoding="utf-8") as fichier:
        fichier.write(secret + "\n")
    # Modifie les permissions (ignoré proprement sur Windows) : privé
    try:
        os.chmod(chemin, 0o600)
    except OSError:
        pass


def secret_depuis_fichier(chemin: str = FICHIER_SECRET) -> str:
    """Relit le secret admin stocké précédemment."""
    with open(chemin, encoding="utf-8") as fichier:
        return fichier.read().strip()


# ---------------------------------------------------------------------
# Garde-fou : connexion BD soumise au TOTP
# ---------------------------------------------------------------------

def connexion_admin_protegee(secret: str, code_fourni: str | None = None,
                             **options_db) -> None:
    """
    Établit la connexion à la base UNIQUEMENT si le code TOTP est valide.

    Enchaînement :
      1. demande le code à 6 chiffres (soit en argument --code, soit par
         saisie masquée) ;
      2. vérifie le code contre le secret admin ;
      3. seulement ensuite ouvre la connexion psycopg2.

    NB : le code change toutes les 30 s ; une vérification qui traîne plus
    qu'une fenêtre d'horloge échouera — c'est voulu.
    """
    import psycopg2

    # 1) Obtention du code
    if code_fourni is None:
        code_fourni = getpass.getpass("Code TOTP à 6 chiffres : ").strip()
    if not code_fourni:
        print("Aucun code fourni. Accès refusé.", file=sys.stderr)
        sys.exit(1)

    # 2) Vérification du second facteur
    if not verifier_code(secret, code_fourni):
        print("Code TOTP invalide ou expiré. Accès refusé.", file=sys.stderr)
        sys.exit(1)

    print("Code TOTP validé. Ouverture de la connexion admin ...")

    # 3) Connexion (avec chiffrement TLS : verify-full)
    #    Priorité : override CLI (options_db["password"]) > variable d'env >
    #    garde centralisé via connexion_role("app_admin").
    if options_db.get("password"):
        # L'appelant a explicitement fourni un mdp (CLI / env) → l'utiliser
        # tel quel, via le builder de configuration standard.
        cfg = configuration()
        cfg["user"] = options_db.get("user") or "app_admin"
        cfg["password"] = options_db["password"]
        cfg["port"] = int(options_db.get("port") or cfg["port"])
        cfg["host"] = options_db.get("host") or cfg["host"]
        cfg["dbname"] = options_db.get("dbname") or cfg["dbname"]
        import psycopg2
        connexion = psycopg2.connect(**cfg)
    else:
        connexion = connexion_role("app_admin")

    with connexion.cursor() as cur:
        cur.execute("SELECT current_user, version();")
        utilisateur, version = cur.fetchone()
    connexion.close()

    print(f"Connexion réussie : {utilisateur}")
    print(f"Identité déclarée  : {version.split(' on ')[0]}\n")


# ---------------------------------------------------------------------
# Interface en ligne de commande
# ---------------------------------------------------------------------

def parser() -> argparse.Namespace:
    """Analyse des arguments de la ligne de commande."""
    p = argparse.ArgumentParser(
        description="Module MFA TOTP protégeant l'accès admin à la base."
    )
    p.add_argument("--demo", action="store_true",
                   help="Auto-test du module TOTP (sans interaction).")
    p.add_argument("--init", action="store_true",
                   help="Génère le secret admin, l'enregistre et affiche le QR.")
    p.add_argument("--test", metavar="CODE",
                   help="Vérifie un code à 6 chiffres contre le secret enregistré.")
    p.add_argument("--guard", action="store_true",
                   help="Connexion BD protégée par TOTP.")
    p.add_argument("--code", metavar="CODE_6CHIFFRES",
                   help="Code TOTP à utiliser avec --guard (sinon saisie masquée).")
    # paramètres de connexion (priorité : CLI > environnement > défaut)
    for cle, valeur in CONFIG_PAR_DEFAUT.items():
        p.add_argument(f"--{cle}", default=None)
    p.add_argument("--compte", default=COMPTE_PAR_DEFAUT,
                   help="Identité affichée dans l'application TOTP.")
    return p.parse_args()


def config_bd(args: argparse.Namespace) -> dict:
    """
    Assemble la configuration BD (priorité : CLI > env > garde).

    Pour le champ ``password`` :
      * si --password sur la CLI → il gagne ;
      * si SECURISYS_DB_PASSWORD dans l'environnement → il gagne ;
      * sinon ``password=None``, signal pour ``garde_admin()`` qu'il doit
        résoudre via ``connexion_role("app_admin")`` (garde anti-défaut
        inclus + SECURISYS_DB_PW_ADMIN).
    """
    cfg = dict(CONFIG_PAR_DEFAUT)
    for cle in cfg:
        valeur_cli = getattr(args, cle, None)
        if valeur_cli is not None:
            cfg[cle] = valeur_cli
        elif ENV_MAP.get(cle) and os.environ.get(ENV_MAP[cle]):
            cfg[cle] = os.environ[ENV_MAP[cle]]
    cfg["port"] = int(cfg["port"] or DEFAUTS["port"])
    return cfg


def main() -> None:
    args = parser()

    # Console Windows par défaut en cp1252 : forçons UTF-8 pour les accents
    # et symboles (→, é, …) sans crash.
    try:
        sys.stdout.reconfigure(encoding="utf-8")
        sys.stderr.reconfigure(encoding="utf-8")
    except (AttributeError, ValueError):
        pass

    # --- Auto-test non interactif (à exécuter dans un CI sans input) ---
    if args.demo:
        secret = generer_secret()
        code = code_courant(secret)
        print(f"1. Secret généré       : {secret}")
        print(f"2. Code TOTP courant    : {code}")
        print(f"3. Premier chiffre 0 → révélateur d'un test unitaire ? "
              f"{code[0] == '0'}")
        valide = verifier_code(secret, code)
        invalide = verifier_code(secret, "000000")
        print(f"4. Vérification code correct : {valide}   (attendu : True)")
        print(f"5. Vérification code faux    : {invalide}  (attendu : False)")
        print(f"6. URI de provisionnement    : "
              f"{uri_provisionnement(secret)}\n")
        if valide and not invalide:
            print("MODULE TOTP OPÉRATIONNEL.")
        else:
            print("ÉCHEC du test. Corrigez le module.", file=sys.stderr)
            sys.exit(1)
        return

    # --- Test d'un code saisi contre le secret enregistré ---
    if args.test:
        try:
            secret = secret_depuis_fichier()
        except FileNotFoundError:
            print("Aucun secret enregistré : lancez d'abord --init.",
                  file=sys.stderr)
            sys.exit(1)
        ok = verifier_code(secret, args.test)
        print(f"Code « {args.test} » : {'valide' if ok else 'invalide ou expiré'}"
              f" (le code change toutes les 30 s).")
        sys.exit(0 if ok else 1)

    # --- Initialisation (génération + affichage du QR) ---
    if args.init:
        secret = generer_secret()
        secret_vers_fichier(secret)
        uri = uri_provisionnement(secret, compte=args.compte)
        print("SECRET ADMIN GÉNÉRÉ et ENREGISTRÉ localement.")
        print(f"Secret (à conserver)  : {secret}")
        print(f"Fichier secret        : {FICHIER_SECRET}")
        print(f"\nScannez ce QR code avec votre application TOTP "
              f"(Google Authenticator, Authy, ...) :\n")
        afficher_qr_ascii(uri)
        print("""
Utilisation :
    python auth/mfa_totp.py --guard          # connexion BD soumise au TOTP
    python auth/mfa_totp.py --test 123456    # vérifier un code
""")
        return

    # --- Garde-fou : connexion BD protégée ---
    if args.guard:
        try:
            secret = secret_depuis_fichier()
        except FileNotFoundError:
            print("Aucun secret enregistré : lancez d'abord --init.",
                  file=sys.stderr)
            sys.exit(1)
        connexion_admin_protegee(secret, args.code, **config_bd(args))
        return

    parser().print_help()


if __name__ == "__main__":
    main()