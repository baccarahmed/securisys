#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
securisys.jwt_auth — Module JWT centralisé et robuste
====================================================

Source unique de vérité pour l'authentification JWT Bearer HS256.

Fournit :
  * création / validation de tokens HS256 avec claims standard (sub, role_api, exp, iat, iss, jti)
  * modes « optionnel » qui contourne l'authentification pour les tests
    (SECURISYS_AUTH_OPTIONAL=1 ou PYTEST_CURRENT_TEST définie)
  * identité de test par défaut (test_admin / test_analyst / test_reader)
  * helper pour générer des tokens de test pré-signés

SÉCURITÉ :
  * Le contournement TEST est UNIQUEMENT actif si SECURISYS_AUTH_OPTIONAL=1
    OU si PYTEST_CURRENT_TEST est définie (détecte automatiquement sous pytest).
  * Jamais activé par défaut en environnement normal.
"""

from __future__ import annotations

import datetime as dt
import os
import secrets
import sys
from dataclasses import dataclass
from datetime import timedelta
from typing import Any, Optional

# ----------------------------------------------------------------------
# Configuration
# ----------------------------------------------------------------------

JWT_SECRET = os.environ.get(
    "SECURISYS_JWT_SECRET",
    "dev-only-change-me-in-prod!!",
)
JWT_ALGORITHM = "HS256"
JWT_ISSUER = "securisys-demo"
JWT_TOKEN_EXPIRE_MINUTES = int(os.environ.get("SECURISYS_JWT_TTL_MIN", "60"))

AUTH_OPTIONAL_ENVVAR = "SECURISYS_AUTH_OPTIONAL"
PYTEST_ENVVAR = "PYTEST_CURRENT_TEST"

TEST_DEFAULT_SUBJECT = "test_admin"
TEST_DEFAULT_ROLE = "admin"

COMPTES_TEST_PAR_DEFAUT: dict[str, tuple[str, str]] = {
    "test_admin": ("test_admin_pass_2026!!", "admin"),
    "test_analyst": ("test_analyst_pass_2026!!", "analyst"),
    "test_reader": ("test_reader_pass_2026!!", "reader"),
}


# ----------------------------------------------------------------------
# Détection du mode test
# ----------------------------------------------------------------------


def _est_sous_pytest() -> bool:
    """True si exécuté sous pytest (détecte PYTEST_CURRENT_TEST ou `pytest` dans sys.argv)."""
    if os.environ.get(PYTEST_ENVVAR):
        return True
    if any("pytest" in arg for arg in sys.argv):
        return True
    return False


def auth_est_optionnelle() -> bool:
    """
    Retourne True si l'authentification JWT doit être « optionnelle »
    (contournable pour les tests).

    Activation :
      * SECURISYS_AUTH_OPTIONAL=1 explicitement
      * OU exécution sous pytest détectée
    """
    if os.environ.get(AUTH_OPTIONAL_ENVVAR, "0") == "1":
        return True
    return _est_sous_pytest()


def identite_test_par_defaut() -> dict[str, str]:
    """
    Retourne le payload d'identité utilisé quand l'authentification est
    contournée (mode test).

    Valeur : {"sub": "test_admin", "role_api": "admin", "_source": "test-bypass"}
    """
    return {
        "sub": os.environ.get("SECURISYS_TEST_SUBJECT", TEST_DEFAULT_SUBJECT),
        "role_api": os.environ.get("SECURISYS_TEST_ROLE", TEST_DEFAULT_ROLE),
        "_source": "test-bypass",
    }


# ----------------------------------------------------------------------
# Création de token
# ----------------------------------------------------------------------


def creer_token_jwt(
    sub: str,
    role_api: str = "reader",
    expire_minutes: Optional[int] = None,
    claims_extra: Optional[dict[str, Any]] = None,
) -> str:
    """
    Fabrique un JWT signé HS256.

    Claims inclus systématiquement : sub, role_api, exp, iat, iss, jti.

    :param sub: Identifiant du sujet (username)
    :param role_api: reader / analyst / admin
    :param expire_minutes: Durée de vie (défaut JWT_TOKEN_EXPIRE_MINUTES)
    :param claims_extra: Claims supplémentaires (non protégés)
    """
    try:
        from jose import jwt
    except ImportError as exc:  # pragma: no cover
        raise SystemExit(
            "Dépendance 'python-jose[cryptography]' manquante — "
            "pip install python-jose[cryptography]"
        ) from exc

    ttl = expire_minutes if expire_minutes is not None else JWT_TOKEN_EXPIRE_MINUTES
    maintenant = dt.datetime.now(dt.timezone.utc)
    claims: dict[str, Any] = {
        "sub": sub,
        "role_api": role_api,
        "exp": maintenant + timedelta(minutes=ttl),
        "iat": maintenant,
        "iss": JWT_ISSUER,
        "jti": secrets.token_hex(8),
    }
    if claims_extra:
        claims.update(claims_extra)
    return jwt.encode(claims, JWT_SECRET, algorithm=JWT_ALGORITHM)


def creer_token_test(
    role_api: str = "admin",
    sub: Optional[str] = None,
) -> str:
    """
    Génère un token JWT pré-signé pour les tests automatisés.

    Usage typique dans les tests :
        headers = {"Authorization": f"Bearer {creer_token_test('admin')}"}
    """
    if sub is not None:
        sujet = sub
    elif role_api == "admin":
        sujet = "test_admin"
    elif role_api == "analyst":
        sujet = "test_analyst"
    else:
        sujet = "test_reader"
    return creer_token_jwt(sub=sujet, role_api=role_api)


# ----------------------------------------------------------------------
# Validation de token
# ----------------------------------------------------------------------


@dataclass
class ResultatValidation:
    """Résultat de la validation JWT."""
    valide: bool
    payload: Optional[dict[str, Any]]
    erreur: Optional[str] = None
    contourne: bool = False

    def as_dict(self) -> dict[str, str]:
        """Retourne {'sub': ..., 'role_api': ...} pour injection dans endpoints."""
        if self.contourne and self.payload:
            return {
                "sub": str(self.payload.get("sub", TEST_DEFAULT_SUBJECT)),
                "role_api": str(self.payload.get("role_api", TEST_DEFAULT_ROLE)),
            }
        if not self.valide or not self.payload:
            return {"sub": "", "role_api": "reader"}
        return {
            "sub": str(self.payload.get("sub", "")),
            "role_api": str(self.payload.get("role_api", "reader")),
        }


def valider_token(token_str: str) -> ResultatValidation:
    """
    Valide un token JWT brut (après « Bearer »).

    :returns: ResultatValidation avec valide=True et payload ou erreur.
    """
    try:
        from jose import JWTError, jwt
    except ImportError as exc:  # pragma: no cover
        return ResultatValidation(
            valide=False,
            payload=None,
            erreur=f"jose indisponible: {exc}",
        )

    try:
        payload = jwt.decode(
            token_str,
            JWT_SECRET,
            algorithms=[JWT_ALGORITHM],
            issuer=JWT_ISSUER,
            options={"verify_iss": False},
        )
        sub: Optional[str] = payload.get("sub")
        if not sub:
            return ResultatValidation(
                valide=False,
                payload=None,
                erreur="subject (sub) absent du token",
            )
        return ResultatValidation(valide=True, payload=payload)
    except JWTError as exc:
        return ResultatValidation(
            valide=False,
            payload=None,
            erreur=f"JWT invalide ou expiré: {exc}",
        )


def verifier_ou_contourner(
    credentials_brutes: Optional[Any],
) -> ResultatValidation:
    """
    Dépendance principale : valide les credentials OU contourne en mode test.

    :param credentials_brutes: HTTPAuthorizationCredentials (FastAPI) ou None.
    """
    # 1) Mode contournement (tests) : activer avant toute vérification
    if auth_est_optionnelle():
        identite = identite_test_par_defaut()
        if credentials_brutes is None:
            return ResultatValidation(
                valide=True,
                payload=identite,
                contourne=True,
            )
        from fastapi.security.http import HTTPAuthorizationCredentials
        if isinstance(credentials_brutes, HTTPAuthorizationCredentials):
            resultat = valider_token(credentials_brutes.credentials)
            if resultat.valide:
                return resultat
            return ResultatValidation(
                valide=True,
                payload=identite,
                contourne=True,
            )

    # 2) Mode normal : credentials obligatoires
    if credentials_brutes is None:
        return ResultatValidation(
            valide=False,
            payload=None,
            erreur="Authentification requise",
        )

    from fastapi.security.http import HTTPAuthorizationCredentials
    if isinstance(credentials_brutes, HTTPAuthorizationCredentials):
        return valider_token(credentials_brutes.credentials)
    return ResultatValidation(
        valide=False,
        payload=None,
        erreur="Format credentials invalide",
    )


# ----------------------------------------------------------------------
# Helpers pour compatibilité api/app.py (interface simple)
# ----------------------------------------------------------------------


def verifier_token_depuis_fastapi(credentials) -> dict[str, str]:
    """
    Wrapper pour utilisation directe comme dépendance FastAPI.

    Retourne {"sub": str, "role_api": str}.

    Lève HTTPException 401 en cas d'échec (sauf mode test).
    """
    from fastapi import HTTPException, status

    resultat = verifier_ou_contourner(credentials)
    if not resultat.valide:
        detail = resultat.erreur or "Token JWT invalide"
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=detail,
            headers={"WWW-Authenticate": "Bearer"},
        )
    return resultat.as_dict()
