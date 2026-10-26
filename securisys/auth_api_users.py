#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
securisys.auth_api_users — Comptes API (table api_users) avec bcrypt
=======================================================================

Helpers + CLI de gestion de la table PostgreSQL ``api_users`` :

  * provisionner un nouveau compte API (bcrypt hash) ;
  * vérifier username/password (retourne le username si valide ou None) ;
  * mettre à jour ``derniere_connexion`` / ``derniere_ip`` après login ;
  * changer mot de passe / désactiver un compte ;
  * lister les comptes (vue ``api_users_vue``, sans hashs).

La connexion PostgreSQL s'appuie sur ``securisys.db_config`` (garde
anti-mots-de-passe par défaut inclus).

USAGE :
  python -m securisys.auth_api_users --lister
  python -m securisys.auth_api_users --ajouter alice --role analyst
  python -m securisys.auth_api_users --verifier alice --mdp Azerty123!
  python -m securisys.auth_api_users --desactiver bob
  python -m securisys.auth_api_users --change-mdp alice --mdp NouveauPass!
"""

from __future__ import annotations

import argparse
import ipaddress
import os
import sys
from datetime import datetime
from typing import Any, Optional

from securisys.db_config import (
    configuration,
    connexion_role,
)


BCRYPT_ROUNDS = 12


def _passlib_ctx():
    """Retourne un contexte CryptContext bcrypt (lazy loading)."""
    try:
        from passlib.context import CryptContext
    except ImportError as exc:  # pragma: no cover
        raise SystemExit(
            "Dépendance 'passlib[bcrypt]' manquante — installez-la : "
            "pip install passlib[bcrypt]"
        ) from exc
    return CryptContext(schemes=["bcrypt"], deprecated="auto")


def hasher_mot_de_passe(clair: str, rounds: int = BCRYPT_ROUNDS) -> str:
    """Hash bcrypt d'un mot de passe en clair."""
    if not isinstance(clair, str) or len(clair) < 6:
        raise ValueError("Mot de passe trop court (min. 6 caractères).")
    return _passlib_ctx().hash(clair, rounds=rounds)


def verifier_mot_de_passe(clair: str, hash_stocke: str) -> bool:
    """
    Vérifie un mot de passe clair contre un hash bcrypt stocké.
    Comparaison temps-constant assurée par passlib.
    """
    try:
        return bool(_passlib_ctx().verify(clair, hash_stocke))
    except Exception:
        return False


def recuperer_hash(username: str, cfg: dict[str, Any] | None = None) -> Optional[tuple[int, str, str]]:
    """
    Récupère ``(id, password_hash, role_api)`` d'un username actif.
    Retourne ``None`` si le compte est inconnu ou désactivé.
    """
    if cfg is None:
        cfg = configuration()
    conn = connexion_role("app_editeur", cfg)
    try:
        with conn, conn.cursor() as cur:
            cur.execute(
                "SELECT id, password_hash, role_api FROM api_users "
                "WHERE username = %s AND est_actif = TRUE LIMIT 1",
                [username],
            )
            ligne = cur.fetchone()
    finally:
        conn.close()
    if not ligne:
        return None
    utilisateur_id, hash_stocke, role_api = ligne
    return int(utilisateur_id), str(hash_stocke), str(role_api)


def verifier_et_marquer_connexion(username: str, clair: str,
                                   ip_client: str | None = None,
                                   cfg: dict[str, Any] | None = None) -> Optional[dict[str, Any]]:
    """
    Vérifie identifiants puis met à jour derniere_connexion / derniere_ip.

    :returns: ``{"id": int, "username": str, "role_api": str}`` si OK,
        sinon ``None``.
    """
    entrees = recuperer_hash(username, cfg=cfg)
    if entrees is None:
        return None
    utilisateur_id, hash_stocke, role_api = entrees
    if not verifier_mot_de_passe(clair, hash_stocke):
        return None

    # Marquage de la connexion (best effort — jamais bloquant si échec)
    if cfg is None:
        cfg = configuration()
    try:
        conn = connexion_role("app_editeur", cfg)
        try:
            with conn, conn.cursor() as cur:
                ip_valide: Any = None
                if ip_client:
                    try:
                        ip_valide = str(ipaddress.ip_address(ip_client))
                    except ValueError:
                        ip_valide = None
                cur.execute(
                    "UPDATE api_users "
                    "SET derniere_connexion = %s, derniere_ip = %s::inet "
                    "WHERE id = %s",
                    [datetime.now().astimezone(), ip_valide, utilisateur_id],
                )
        finally:
            conn.close()
    except Exception:  # noqa: BLE001
        pass

    return {
        "id": utilisateur_id,
        "username": username,
        "role_api": role_api,
    }


def ajouter_utilisateur(username: str, mdp_clair: str,
                        role_api: str = "reader",
                        nom_affiche: str | None = None,
                        email: str | None = None,
                        cfg: dict[str, Any] | None = None) -> int:
    """Insère un nouveau compte. Retourne l'ID du nouvel utilisateur."""
    if role_api not in {"reader", "analyst", "admin"}:
        raise ValueError(
            f"role_api invalide : {role_api!r}. Attendu reader/analyst/admin."
        )
    if cfg is None:
        cfg = configuration()
    h = hasher_mot_de_passe(mdp_clair)
    conn = connexion_role("app_editeur", cfg)
    try:
        with conn, conn.cursor() as cur:
            cur.execute(
                "INSERT INTO api_users (username, password_hash, role_api, "
                "nom_affiche, email) VALUES (%s, %s, %s, %s, %s) RETURNING id",
                [username, h, role_api, nom_affiche, email],
            )
            new_id = cur.fetchone()[0]
    finally:
        conn.close()
    return int(new_id)


def desactiver_utilisateur(username: str,
                           cfg: dict[str, Any] | None = None) -> bool:
    """Passe ``est_actif = FALSE``. Retourne True si une ligne a touché."""
    if cfg is None:
        cfg = configuration()
    conn = connexion_role("app_admin", cfg)  # désactiver → admin uniquement
    try:
        with conn, conn.cursor() as cur:
            cur.execute(
                "UPDATE api_users SET est_actif = FALSE WHERE username = %s",
                [username],
            )
            return cur.rowcount > 0
    finally:
        conn.close()


def changer_mot_de_passe(username: str, nouveau_mdp: str,
                         cfg: dict[str, Any] | None = None) -> bool:
    if cfg is None:
        cfg = configuration()
    h = hasher_mot_de_passe(nouveau_mdp)
    conn = connexion_role("app_admin", cfg)
    try:
        with conn, conn.cursor() as cur:
            cur.execute(
                "UPDATE api_users SET password_hash = %s WHERE username = %s",
                [h, username],
            )
            return cur.rowcount > 0
    finally:
        conn.close()


def lister_utilisateurs(cfg: dict[str, Any] | None = None) -> list[dict[str, Any]]:
    """Liste via vue api_users_vue (hash JAMAIS exposé)."""
    if cfg is None:
        cfg = configuration()
    conn = connexion_role("app_observateur", cfg)
    try:
        with conn, conn.cursor() as cur:
            cur.execute(
                "SELECT id, username, role_api, nom_affiche, email, "
                "est_actif, cree_le, modifie_le, derniere_connexion, "
                "derniere_ip FROM api_users_vue ORDER BY id"
            )
            colonnes = [d[0] for d in cur.description]
            return [dict(zip(colonnes, l)) for l in cur.fetchall()]
    finally:
        conn.close()


# =====================================================================
#  CLI
# =====================================================================
def _cli() -> None:
    p = argparse.ArgumentParser(description=__doc__.splitlines()[4])
    p.add_argument("--lister", action="store_true",
                   help="Liste les comptes API depuis api_users_vue.")
    p.add_argument("--ajouter", metavar="USERNAME",
                   help="Username du compte à créer.")
    p.add_argument("--role", default="reader",
                   choices=["reader", "analyst", "admin"],
                   help="Rôle API du nouveau compte (défaut : reader).")
    p.add_argument("--nom-affiche", metavar="NOM", default=None)
    p.add_argument("--email", metavar="COURRIEL", default=None)
    p.add_argument("--mdp", metavar="MOT_DE_PASSE", default=None,
                   help="Mot de passe pour --ajouter / --change-mdp.")
    p.add_argument("--verifier", metavar="USERNAME",
                   help="Username pour tester --mdp.")
    p.add_argument("--desactiver", metavar="USERNAME",
                   help="Désactive (est_actif=FALSE) un compte.")
    p.add_argument("--change-mdp", metavar="USERNAME",
                   help="Compte dont on veut changer le mdp.")
    args = p.parse_args()

    if args.lister:
        lignes = lister_utilisateurs()
        if not lignes:
            print("Aucun compte API. Appliquez d'abord "
                  "database/migrations/003_api_users.sql")
            return
        print(f"{'id':>3}  {'username':<20} {'role':<10} {'actif':<6} "
              f"{'dernière connexion':<28} {'email'}")
        for l in lignes:
            print(f"{l['id']:>3}  {l['username']:<20} {l['role_api']:<10} "
                  f"{'OUI' if l['est_actif'] else 'NON':<6} "
                  f"{str(l.get('derniere_connexion') or ''):<28} "
                  f"{l.get('email') or ''}")
        return

    if args.ajouter:
        if not args.mdp:
            raise SystemExit("Option --mdp obligatoire avec --ajouter.")
        new_id = ajouter_utilisateur(
            username=args.ajouter,
            mdp_clair=args.mdp,
            role_api=args.role,
            nom_affiche=args.nom_affiche,
            email=args.email,
        )
        print(f"Compte créé : id={new_id} username={args.ajouter} "
              f"role_api={args.role}")
        return

    if args.verifier:
        if not args.mdp:
            raise SystemExit("Option --mdp obligatoire avec --verifier.")
        resultat = verifier_et_marquer_connexion(args.verifier, args.mdp,
                                                 ip_client="127.0.0.1")
        if resultat is None:
            print(f"ÉCHEC — identifiants invalides pour {args.verifier!r}.")
            sys.exit(2)
        print(f"OK — {resultat['username']} (id={resultat['id']}, "
              f"role_api={resultat['role_api']})")
        return

    if args.desactiver:
        ok = desactiver_utilisateur(args.desactiver)
        print(f"Compte {args.desactiver!r} : "
              + ("désactivé" if ok else "INTROUVABLE"))
        sys.exit(0 if ok else 1)

    if args.change_mdp:
        if not args.mdp:
            raise SystemExit("Option --mdp obligatoire avec --change-mdp.")
        ok = changer_mot_de_passe(args.change_mdp, args.mdp)
        print(f"Mot de passe {args.change_mdp!r} : "
              + ("mis à jour" if ok else "ÉCHEC (compte introuvable)"))
        sys.exit(0 if ok else 1)

    p.print_help()


if __name__ == "__main__":
    _cli()
