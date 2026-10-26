#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
securisys.db_config — Configuration PostgreSQL partagée + garde anti-défaut
=============================================================================

Point de rassemblement de toute la configuration de connexion à PostgreSQL,
ainsi que du garde interdisant les mots de passe de démonstration dans un
environnement supposé de production.

Tous les modules du projet qui ont besoin de contacter la base DOIVENT
utiliser ce package plutôt que de définir leurs propres
``DEFAUTS`` / ``ENV_MAP`` / mots de passe hardcodés :

  - database/alertes_siem.py         (écriture journal append-only)
  - database/lecture_siem.py         (lecture observateur)
  - auth/mfa_totp.py                 (garde admin + TOTP)
  - api/app.py                       (API HTTP)
  - dashboard/app.py                 (dashboard Streamlit)
  - gmail_security_module/pipeline.py (Gmail → journal Postgres)
"""

from __future__ import annotations

import hmac
import os
import stat
import sys
from typing import Any

# ----------------------------------------------------------------------
# Chemins globaux
# ----------------------------------------------------------------------
PROJET_RACINE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CA_TLS = os.path.join(PROJET_RACINE, "docker", "tls", "ca.crt")

# ----------------------------------------------------------------------
# Configuration hôte / port / base
# ----------------------------------------------------------------------
DEFAUTS: dict[str, Any] = {
    "host": "localhost",
    "port": 55432,
    "dbname": "securisys_demo",
}
ENV_MAP: dict[str, str] = {
    "host": "SECURISYS_DB_HOST",
    "port": "SECURISYS_DB_PORT",
    "dbname": "SECURISYS_DB_NAME",
}

# ----------------------------------------------------------------------
# Garde anti-mots-de-passe par défaut
# ----------------------------------------------------------------------
_ROLES = ("app_admin", "app_editeur", "app_lecteur", "app_observateur")
_MDP_DEMO: frozenset[str] = frozenset({
    "mdp_admin_demo",
    "mdp_editeur_demo",
    "mdp_lecteur_demo",
    "mdp_observateur_demo",
})
_ENV_PAR_ROLE: dict[str, str] = {
    "app_admin": "SECURISYS_DB_PW_ADMIN",
    "app_editeur": "SECURISYS_DB_PW_EDITEUR",
    "app_lecteur": "SECURISYS_DB_PW_LECTURE",
    "app_observateur": "SECURISYS_DB_PW_OBSERVATEUR",
}
_MDP_DEMO_PAR_ROLE: dict[str, str] = {
    "app_admin": "mdp_admin_demo",
    "app_editeur": "mdp_editeur_demo",
    "app_lecteur": "mdp_lecteur_demo",
    "app_observateur": "mdp_observateur_demo",
}

_ENVS_DEMO_ACCEPTES = {
    "développement", "development", "dev",
    "demo", "démostration", "test", "tests",
}


def _securisys_env() -> str:
    return os.environ.get("SECURISYS_ENV", "développement").strip().lower()


def _est_demo_autorisee(forcer_demo_ok: bool = False) -> bool:
    if forcer_demo_ok:
        return True
    return _securisys_env() in _ENVS_DEMO_ACCEPTES


def _mot_de_passe_role(role: str, forcer_demo_ok: bool = False) -> str:
    """
    Retourne le mot de passe de connexion à utiliser pour ``role``.

    Ordre de résolution :
      1. Variable d'environnement dédiée (``SECURISYS_DB_PW_*``).
      2. Mot de passe de démo **interdit** hors environnement « demo ».

    :raises RuntimeError: en prod-like si on tente d'utiliser un mdp démo.
    :raises KeyError: si ``role`` n'est pas un rôle connu.
    """
    if role not in _ROLES:
        raise KeyError(f"Rôle PostgreSQL inconnu : {role!r} (attendu l'un de {_ROLES})")

    env_cle = _ENV_PAR_ROLE[role]
    if os.environ.get(env_cle):
        return os.environ[env_cle]

    mdp_defaut = _MDP_DEMO_PAR_ROLE[role]
    if mdp_defaut in _MDP_DEMO and not _est_demo_autorisee(forcer_demo_ok):
        raise RuntimeError(
            "SÉCURITÉ : mot de passe par défaut détecté pour le rôle "
            f"'{role}'. En production, définissez la variable d'env "
            f"'{env_cle}' (ou réglez SECURISYS_ENV=dev pour utiliser "
            "les identifiants de la phase démo)."
        )
    return mdp_defaut


def mdp_role_est_defaut(role: str) -> bool:
    """True si le mot de passe résolu pour ``role`` est toujours le démo
    (utile pour afficher un avertissement en surface du dashboard)."""
    if role not in _ROLES:
        return False
    return not bool(os.environ.get(_ENV_PAR_ROLE[role]))


# ----------------------------------------------------------------------
# Construction de la config + ouverture de connexion
# ----------------------------------------------------------------------

def configuration() -> dict[str, Any]:
    """
    Assemble la configuration de connexion.

    Priorité :
      * variables d'environnement ``SECURISYS_DB_HOST/PORT/NAME`` ;
      * sinon les DEFAUTS (localhost:55432 / securisys_demo).

    Les champs ``sslmode`` et ``sslrootcert`` sont toujours ajoutés
    (SSL verify-full → mini-PKI locale ``docker/tls/ca.crt``). Ils sont
    surchargeables via ``SECURISYS_DB_SSLMODE`` / ``SECURISYS_DB_SSLROOTCERT``.
    """
    cfg: dict[str, Any] = dict(DEFAUTS)
    for cle in cfg:
        env_cle = ENV_MAP[cle]
        if os.environ.get(env_cle):
            cfg[cle] = os.environ[env_cle]
    cfg["port"] = int(cfg["port"])
    cfg["sslmode"] = os.environ.get("SECURISYS_DB_SSLMODE", "verify-full")
    cfg["sslrootcert"] = os.environ.get("SECURISYS_DB_SSLROOTCERT", CA_TLS)
    return cfg


def _connexion(role: str, mot_de_passe: str, cfg: dict[str, Any]):
    """
    Ouvre une connexion ``psycopg2`` pour ``role``, avec TLS full et
    timeout de 5 s. N'impose PAS la résolution du mot de passe via le
    garde : permet aux appeleurs d'injecter un mdp issu de TOTP ou d'une
    autre source de confiance.

    :raises SystemExit: si ``psycopg2`` n'est pas installé.
    """
    try:
        import psycopg2
    except ImportError as exc:  # pragma: no cover - env sans psycopg2
        raise SystemExit(
            "Module 'psycopg2' manquant — installez-le : "
            "pip install psycopg2-binary"
        ) from exc

    kwargs: dict[str, Any] = dict(cfg)
    kwargs.update({
        "user": role,
        "password": mot_de_passe,
        "connect_timeout": 5,
    })
    return psycopg2.connect(**kwargs)


def connexion_role(role: str, cfg: dict[str, Any] | None = None):
    """
    Helpers 90% des cas : ouvre une connexion pour ``role`` en résolvant
    automatiquement le mot de passe (garde inclus).
    """
    if cfg is None:
        cfg = configuration()
    return _connexion(role, _mot_de_passe_role(role), cfg)


def _poser_contexte(cursor, utilisateur_id: str | int | None,
                    departement: str | None) -> None:
    """
    Pose les variables de session PostgreSQL qui pilotent les politiques
    RLS (``app.utilisateur_id`` et ``app.departement``). Utilisé côté
    éditeur avant d'insérer dans ``security_events`` afin de respecter
    les WITH CHECK de la table.
    """
    uid = str(utilisateur_id) if utilisateur_id is not None else ""
    cursor.execute("SELECT set_config('app.utilisateur_id', %s, TRUE)", [uid])
    cursor.execute("SELECT set_config('app.departement', %s, TRUE)",
                   [departement or ""])


def _chmod600_sur_posix(chemin: str) -> None:
    """
    Applique chmod 0600 (propriétaire seul) sur ``chemin`` sous POSIX.
    Silencieux sur Windows (la gestion des ACL est laissée à NTFS / DPAPI).
    """
    if os.name != "posix" or not os.path.exists(chemin):
        return
    try:
        os.chmod(chemin, stat.S_IRUSR | stat.S_IWUSR)
    except PermissionError:
        pass


def _hmac_constant_equal(a: str, b: str) -> bool:
    """Comparaison temps-constant de deux chaînes utf-8."""
    return hmac.compare_digest(a.encode("utf-8"), b.encode("utf-8"))


def inserer_racine_sur_sys_path() -> None:
    """
    Garantit que la racine du projet est présente sur ``sys.path`` pour
    importer les modules ``email_security``, ``gmail_security_module``,
    ``ai_modules``, etc. Sans effet si elle s'y trouve déjà.
    """
    if PROJET_RACINE not in sys.path:
        sys.path.insert(0, PROJET_RACINE)
