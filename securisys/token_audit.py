#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
securisys.token_audit — Audit trail PostgreSQL + purge tokens
=============================================================

Responsabilités (Évo 4/4) :

 1. Audit trail inaltérable (append-only) de TOUTE opération de
    chiffrement / déchiffrement de token Gmail :
        * date, opération (ENCRYPT / DECRYPT / ROTATE / AUTO_MIGRATE),
        * backend (dpapi/aes/desactive),
        * utilisateur système, pid,
        * empreinte SHA-256 DU CONTENU CHIFFRÉ (pas du clair !),
        * succès/échec + message d'erreur.
    Table ``token_crypto_audit`` créée automatiquement (idempotent).

 2. Purge automatique des tokens OAuth2 inutilisés depuis > TTL (90 j par
    défaut, surchargeable ``SECURISYS_TOKEN_PURGE_DAYS``). Métriques
    d'utilisation mises à jour via ``marquer_utilisation_token()`` à
    chaque accès réussi.

 3. Helpers pour dashboard Streamlit et endpoint admin rotate-key.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import os
import socket
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Optional

# ----------------------------------------------------------------------
# Configuration
# ----------------------------------------------------------------------

DEFAULT_PURGE_DAYS = int(os.environ.get("SECURISYS_TOKEN_PURGE_DAYS", "90"))
DEFAULT_AUDIT_TABLE = "token_crypto_audit"
DEFAULT_TOKEN_USAGE_TABLE = "token_usage"

# Préfixe utilisé pour SHA-256 de contenu chiffré (défini pour éviter
# toute confusion potentielle avec d'autres hashes internes)
_HASH_PREFIX = "securisys-token-crypto-v1:"


# ----------------------------------------------------------------------
# Dataclasses
# ----------------------------------------------------------------------


@dataclass
class OperationCrypto:
    """Représente une opération à journaliser."""
    operation: str          # ENCRYPT | DECRYPT | ROTATE | AUTO_MIGRATE | PURGE
    backend: str            # dpapi | aes | desactive | inconnu
    chemin: str
    empreinte: str          # SHA-256 (contenu chiffré, pas clair !)
    succes: bool
    erreur: Optional[str] = None
    meta: Optional[dict[str, Any]] = None


# ----------------------------------------------------------------------
# Helpers bas-niveau
# ----------------------------------------------------------------------


def _empreinte_contenu_octets(data: bytes) -> str:
    """SHA-256 de ``data``, préfixée. Utilisée SUR LE CONTENU CHIFFRÉ."""
    digest = hashlib.sha256(data).hexdigest()
    return f"{_HASH_PREFIX}{digest}"


def _now_utc() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


def _username_systeme() -> str:
    try:
        import getpass
        return getpass.getuser()
    except Exception:
        return "inconnu"


def _hostname() -> str:
    try:
        return socket.getfqdn()
    except Exception:
        return socket.gethostname() or "inconnu"


# ----------------------------------------------------------------------
# Initialisation des tables (idempotent, 100% sûr)
# ----------------------------------------------------------------------


def initialiser_tables_audit(role: str = "app_editeur", force_retry: bool = False) -> bool:
    """
    Crée la table ``token_crypto_audit`` (append-only) et ``token_usage``
    si elles n'existent pas. GRANT au rôle observateur en lecture seule
    pour dashboard/endpoint.

    :returns: True si tables créées/existent, False si BDD injoignable
              (psycopg2 absent, connexion KO, creds invalides…).
              La fonction NE LÈVE JAMAIS (elle est appelée depuis des
              chemins critiques de chiffrement/déchiffrement) — juste
              un warning silencieux.
    """
    try:
        from securisys.db_config import connexion_role
    except Exception:
        return False

    try:
        with connexion_role(role) as conn:
            conn.autocommit = True
            with conn.cursor() as cur:
                # --- token_crypto_audit ---
                cur.execute(f"""
                CREATE TABLE IF NOT EXISTS {DEFAULT_AUDIT_TABLE} (
                    id BIGSERIAL PRIMARY KEY,
                    horodatage TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                    operation VARCHAR(16) NOT NULL CHECK (operation IN (
                        'ENCRYPT','DECRYPT','ROTATE','AUTO_MIGRATE','PURGE'
                    )),
                    backend VARCHAR(16) NOT NULL,
                    chemin VARCHAR(1024) NOT NULL,
                    empreinte VARCHAR(128) NOT NULL,
                    succes BOOLEAN NOT NULL,
                    erreur TEXT,
                    utilisateur_systeme VARCHAR(128) NOT NULL,
                    hostname VARCHAR(256) NOT NULL,
                    pid INTEGER NOT NULL,
                    meta JSONB
                );
                """)
                # Index pour dashboard « dernières opérations »
                cur.execute(f"""
                CREATE INDEX IF NOT EXISTS idx_{DEFAULT_AUDIT_TABLE}_horodatage
                ON {DEFAULT_AUDIT_TABLE} (horodatage DESC);
                """)
                # GRANT lecture à app_observateur
                try:
                    cur.execute(f"""
                    GRANT SELECT ON {DEFAULT_AUDIT_TABLE} TO app_observateur;
                    """)
                except Exception:
                    pass
                # GRANT écriture à app_editeur (peut déjà avoir)
                try:
                    cur.execute(f"""
                    GRANT INSERT, SELECT ON {DEFAULT_AUDIT_TABLE} TO app_editeur;
                    GRANT USAGE, SELECT ON SEQUENCE {DEFAULT_AUDIT_TABLE}_id_seq TO app_editeur;
                    """)
                except Exception:
                    pass

                # --- token_usage (pour la purge) ---
                cur.execute(f"""
                CREATE TABLE IF NOT EXISTS {DEFAULT_TOKEN_USAGE_TABLE} (
                    token_path VARCHAR(1024) PRIMARY KEY,
                    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                    last_access TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                    access_count BIGINT NOT NULL DEFAULT 0,
                    backend VARCHAR(16)
                );
                """)
                try:
                    cur.execute(f"""
                    GRANT SELECT ON {DEFAULT_TOKEN_USAGE_TABLE} TO app_observateur;
                    GRANT INSERT, UPDATE, SELECT ON {DEFAULT_TOKEN_USAGE_TABLE} TO app_editeur;
                    """)
                except Exception:
                    pass
        return True
    except Exception:
        return False


# ----------------------------------------------------------------------
# 1. Journalisation d'opération (append-only)
# ----------------------------------------------------------------------


def journaliser_operation(op: OperationCrypto) -> bool:
    """
    Insère une ligne dans ``token_crypto_audit``. Silencieux si BDD KO.
    :returns: True si journalisé, False sinon.
    """
    try:
        from securisys.db_config import connexion_role
    except Exception:
        return False

    try:
        meta_json = json.dumps(op.meta) if op.meta else None
        with connexion_role("app_editeur") as conn:
            conn.autocommit = True
            with conn.cursor() as cur:
                cur.execute(f"""
                    INSERT INTO {DEFAULT_AUDIT_TABLE} (
                        operation, backend, chemin, empreinte, succes, erreur,
                        utilisateur_systeme, hostname, pid, meta
                    ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                """, (
                    op.operation.upper(),
                    op.backend,
                    op.chemin,
                    op.empreinte,
                    bool(op.succes),
                    op.erreur,
                    _username_systeme(),
                    _hostname(),
                    os.getpid(),
                    meta_json,
                ))
        return True
    except Exception:
        return False


# ----------------------------------------------------------------------
# 2. Métriques d'utilisation (pour purge TTL)
# ----------------------------------------------------------------------


def marquer_utilisation_token(chemin: str, backend: str) -> None:
    """
    Met à jour (UPSERT) ``token_usage.last_access`` + incrémente count.

    À appeler À CHAQUE fois qu'un token est utilisé avec succès
    (post-déchiffrement OK). Silencieux si BDD KO.
    """
    try:
        from securisys.db_config import connexion_role
    except Exception:
        return
    try:
        with connexion_role("app_editeur") as conn:
            conn.autocommit = True
            with conn.cursor() as cur:
                cur.execute(f"""
                    INSERT INTO {DEFAULT_TOKEN_USAGE_TABLE}
                        (token_path, last_access, access_count, backend)
                    VALUES (%s, NOW(), 1, %s)
                    ON CONFLICT (token_path) DO UPDATE SET
                        last_access = NOW(),
                        access_count = {DEFAULT_TOKEN_USAGE_TABLE}.access_count + 1,
                        backend = EXCLUDED.backend
                """, (chemin, backend))
    except Exception:
        pass


# ----------------------------------------------------------------------
# 3. Purge automatique (TTL 90 j sans utilisation)
# ----------------------------------------------------------------------


def lister_tokens_a_purger(chemin_token_defaut: str,
                           ttl_jours: int = DEFAULT_PURGE_DAYS) -> list[str]:
    """
    Retourne la liste des chemins de tokens dont le ``last_access``
    est antérieur à ``now - ttl_jours``. Si BDD injoignable, se rabat
    sur le ``mtime`` du fichier système (heuristique).

    ``chemin_token_defaut`` : TOKEN_PATH principal (chemin par défaut).
    """
    seuil = _now_utc() - dt.timedelta(days=ttl_jours)
    resultats: list[str] = []

    # --- Source principale : token_usage (Bonne qualité)
    try:
        from securisys.db_config import connexion_role
        with connexion_role("app_observateur") as conn:
            with conn.cursor() as cur:
                cur.execute(f"""
                    SELECT token_path FROM {DEFAULT_TOKEN_USAGE_TABLE}
                    WHERE last_access < %s
                """, (seuil,))
                for (path,) in cur.fetchall():
                    resultats.append(path)
    except Exception:
        pass

    # --- Heuristique fallback : mtime du fichier
    defauts = [chemin_token_defaut]
    for d in defauts:
        try:
            p = Path(d)
            if not p.exists():
                continue
            mtime = dt.datetime.fromtimestamp(p.stat().st_mtime, dt.timezone.utc)
            if mtime < seuil and d not in resultats:
                resultats.append(d)
        except Exception:
            continue

    # Doublons
    vus = set()
    uniques = []
    for c in resultats:
        if c not in vus:
            vus.add(c)
            uniques.append(c)
    return uniques


def purger_tokens_inutilises(chemin_token_defaut: str,
                             ttl_jours: int = DEFAULT_PURGE_DAYS,
                             dry_run: bool = False) -> list[dict[str, Any]]:
    """
    Supprime les tokens non utilisés depuis ``ttl_jours``.

    :returns: Liste de {'chemin', 'supprime', 'erreur'} pour audit.
    :dry_run: Si True, ne supprime rien, liste seulement.
    """
    cibles = lister_tokens_a_purger(chemin_token_defaut, ttl_jours)
    bilan: list[dict[str, Any]] = []
    for chemin in cibles:
        entree = {"chemin": chemin, "supprime": False, "erreur": None}
        try:
            p = Path(chemin)
            if not p.exists():
                entree["erreur"] = "fichier introuvable"
            elif dry_run:
                entree["supprime"] = False
            else:
                # Lecture pour empreinte audit (post-chiffrement si existant)
                try:
                    donnees = p.read_bytes()
                    empreinte = _empreinte_contenu_octets(donnees)
                except Exception:
                    empreinte = _HASH_PREFIX + "indeterminable"
                p.unlink()
                entree["supprime"] = True
                # Purge audit → enregistre la suppression
                journaliser_operation(OperationCrypto(
                    operation="PURGE",
                    backend="systeme",
                    chemin=chemin,
                    empreinte=empreinte,
                    succes=True,
                    meta={"ttl_jours": ttl_jours, "dry_run": dry_run},
                ))
        except Exception as e:
            entree["erreur"] = f"{type(e).__name__}: {e}"
        bilan.append(entree)
    return bilan


# ----------------------------------------------------------------------
# 4. Helpers pour dashboard / endpoint admin
# ----------------------------------------------------------------------


def dernires_operations(limite: int = 50) -> list[dict[str, Any]]:
    """
    Retourne les ``limite`` dernières opérations (horodatage DESC).
    Utilisé par le dashboard Streamlit (expander audit) et
    l'endpoint admin. Liste vide si BDD KO.
    """
    try:
        from securisys.db_config import connexion_role
    except Exception:
        return []
    try:
        with connexion_role("app_observateur") as conn:
            with conn.cursor() as cur:
                cur.execute(f"""
                    SELECT id, horodatage, operation, backend, chemin,
                           empreinte, succes, erreur,
                           utilisateur_systeme, hostname, pid, meta
                    FROM {DEFAULT_AUDIT_TABLE}
                    ORDER BY horodatage DESC, id DESC
                    LIMIT %s
                """, (int(limite),))
                colonnes = [desc[0] for desc in cur.description]
                lignes = []
                for row in cur.fetchall():
                    ligne = dict(zip(colonnes, row))
                    if isinstance(ligne.get("meta"), (str, bytes)):
                        try:
                            ligne["meta"] = json.loads(ligne["meta"])
                        except Exception:
                            pass
                    lignes.append(ligne)
                return lignes
    except Exception:
        return []


def statut_utilisation_token(chemin_token_defaut: str) -> dict[str, Any]:
    """
    Statut agrégé d'un token : 1ère utilisation, dernière utilisation,
    nombre d'accès, et verdict purge (doit/ne doit pas être purgé).
    """
    try:
        from securisys.db_config import connexion_role
    except Exception:
        return {"erreur": "bd-indisponible"}
    try:
        with connexion_role("app_observateur") as conn:
            with conn.cursor() as cur:
                cur.execute(f"""
                    SELECT created_at, last_access, access_count, backend
                    FROM {DEFAULT_TOKEN_USAGE_TABLE}
                    WHERE token_path = %s
                """, (chemin_token_defaut,))
                row = cur.fetchone()
                if not row:
                    # Aucune trace d'usage → heuristique fichier
                    p = Path(chemin_token_defaut)
                    mtime = None
                    if p.exists():
                        mtime = dt.datetime.fromtimestamp(p.stat().st_mtime, dt.timezone.utc)
                    return {
                        "tracked": False,
                        "existe_fichier": p.exists(),
                        "mtime": mtime.isoformat() if mtime else None,
                        "a_purger": (
                            (mtime is not None) and
                            (mtime < _now_utc() - dt.timedelta(days=DEFAULT_PURGE_DAYS))
                        ),
                    }
                created, last, count, backend = row
                return {
                    "tracked": True,
                    "created_at": created.isoformat() if created else None,
                    "last_access": last.isoformat() if last else None,
                    "access_count": int(count or 0),
                    "backend": backend,
                    "a_purger": (
                        (last is not None) and
                        (last < _now_utc() - dt.timedelta(days=DEFAULT_PURGE_DAYS))
                    ),
                }
    except Exception as e:
        return {"erreur": f"{type(e).__name__}: {e}"}
