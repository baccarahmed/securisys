#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
app.py — API HTTP légère (FastAPI) pour la plateforme de sécurisation
=====================================================================
Plateforme de sécurisation d'entreprise — Prototype

Expose les mêmes données que le dashboard Streamlit mais via un point
d'accès JSON REST, déconnecté du format CSV. Conçu pour :
  - alimenter des clients externes (SOC SIEM, webhooks, audits) ;
  - séparer la logique métier (modules) de la présentation ;
  - rendre les données testables via des appels HTTP.

ENDPOINTS :
  GET  /api/sante          — vérification DB + TLS (health check, PUBLIC)
  GET  /api/alertes        — ALERTE_ANOMALIE du journal security_events
  GET  /api/journal        — tous types du journal security_events
  GET  /api/comptes        — distribution type × gravité
  GET  /api/verdicts       — verdicts anti-phishing (CSV)
  GET  /api/rapport        — rapport de détection (CSV)
  GET  /api/integrite      — vérification chaîne de hachage immuable
  POST /api/auth/verify    — vérification TOTP (D1 : garde admin)
  POST /api/auth/token     — échange creds admin → JWT Bearer (démo)

DÉMARRAGE :
  uvicorn api.app:app --host 0.0.0.0 --port 8443 --reload
"""

from __future__ import annotations

import datetime as dt
import os
import sys
from datetime import timedelta
from typing import Any

from fastapi import Depends, FastAPI, HTTPException, Query, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
import pandas as pd
from pydantic import BaseModel

# -- Chemins du projet ---------------------------------------------------
RACINE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(RACINE, "database"))
sys.path.insert(0, os.path.join(RACINE, "auth"))

# -- Authentification JWT Bearer -----------------------------------------
# Clé partagée (démo SEULEMENT : en production, utiliser un coffre-fort
# type Hashicorp Vault / AWS KMS / variable d'env SECURISYS_JWT_SECRET).
# Algorithme HS256 = HMAC-SHA256, symétrique, adapté à une API mono-service.
#
# NOUVEAU (2026-09) : délégation à securisys.jwt_auth, source unique de vérité.
#   - création/validation HS256
#   - contournement automatique en mode test
#     (SECURISYS_AUTH_OPTIONAL=1 ou sous pytest)
_JWT_SECRET = os.environ.get("SECURISYS_JWT_SECRET", "dev-only-change-me-in-prod!!")
_JWT_ALGORITHM = "HS256"
_JWT_TOKEN_EXPIRE_MINUTES = int(os.environ.get("SECURISYS_JWT_TTL_MIN", "60"))

try:
    from securisys.jwt_auth import (
        creer_token_jwt as _creer_token_externe,
        verifier_token_depuis_fastapi as _verifier_token_externe,
        auth_est_optionnelle,
    )
    _JWT_MODULE_DISPONIBLE = True
except Exception:  # noqa: BLE001 — fallback sur l'implémentation locale
    _JWT_MODULE_DISPONIBLE = False
    def auth_est_optionnelle() -> bool:  # compatibilité fallback
        return (
            os.environ.get("SECURISYS_AUTH_OPTIONAL", "0") == "1"
            or bool(os.environ.get("PYTEST_CURRENT_TEST"))
        )

# Comptes locaux autorisés à demander un token (phase démo).
# En production : remplacer par requête PostgreSQL sur table users + hash bcrypt.
_COMPTES_DEMO: dict[str, str] = {
    "admin_demo": "admin_soc_demo_2026",
}

_security = HTTPBearer(auto_error=False)  # None si pas d'en-tête (pour /sante)


# == Helpers d'authentification ==
# Deux sources d'identité, par ordre de préférence :
#   1) Table PostgreSQL api_users (bcrypt, migrations/003_api_users.sql)
#   2) Comptes démo local en clair (SECURISYS_API_DEMO_USERS ; rétro-compat).
# La table prévaut dès qu'elle existe ET qu'elle contient au moins 1 compte
# actif. Cela permet de basculer vers bcrypt sans casse lors du premier
# passage de la migration.

_API_USERS_DEMO_PAR_DEFAUT: dict[str, tuple[str, str]] = {
    # (password_clair, role_api)
    "admin_demo": ("admin_soc_demo_2026", "admin"),
}


def _charger_utilisateurs_demo() -> dict[str, tuple[str, str]]:
    """Charge ``SECURISYS_API_DEMO_USERS`` si fourni en JSON, sinon defaults."""
    import json as _json
    brut = os.environ.get("SECURISYS_API_DEMO_USERS")
    if not brut:
        return dict(_API_USERS_DEMO_PAR_DEFAUT)
    try:
        obj = _json.loads(brut)
        if not isinstance(obj, dict):
            raise ValueError("Format attendu : {username: [password, role_api]}")
        sortie: dict[str, tuple[str, str]] = {}
        for user, val in obj.items():
            if (
                not isinstance(val, (list, tuple))
                or len(val) < 2
                or val[1] not in {"reader", "analyst", "admin"}
            ):
                continue
            sortie[str(user)] = (str(val[0]), str(val[1]))
        return sortie or dict(_API_USERS_DEMO_PAR_DEFAUT)
    except Exception:
        return dict(_API_USERS_DEMO_PAR_DEFAUT)


def _api_users_table_active() -> bool:
    """Test rapide (best-effort) de l'existence + population de api_users."""
    try:
        from securisys.db_config import connexion_role, configuration
        conn = connexion_role("app_observateur", configuration())
        try:
            with conn, conn.cursor() as cur:
                cur.execute(
                    "SELECT EXISTS ("
                    "  SELECT FROM information_schema.tables "
                    "  WHERE table_name = 'api_users' AND table_schema='public')"
                )
                if not cur.fetchone()[0]:
                    return False
                cur.execute("SELECT count(*) FROM api_users WHERE est_actif = TRUE")
                return int(cur.fetchone()[0]) > 0
        finally:
            conn.close()
    except Exception:
        return False


def _authentifier_postgres(username: str, password: str) -> tuple[bool, str]:
    """Retourne (ok, role_api) depuis api_users. Si échec → (False, "")."""
    try:
        from securisys.auth_api_users import verifier_et_marquer_connexion
        resultat = verifier_et_marquer_connexion(username, password,
                                                  ip_client="127.0.0.1")
        if resultat is None:
            return False, ""
        return True, resultat["role_api"]
    except Exception:
        return False, ""


def _authentifier_demo(username: str, password: str) -> tuple[bool, str]:
    """Fallback local (comptes demo). Comparaison temps-constant."""
    import hmac
    demo = _charger_utilisateurs_demo()
    entry = demo.get(username)
    if entry is None:
        return False, ""
    attendu, role_api = entry
    if not hmac.compare_digest(password, attendu):
        return False, ""
    return True, role_api


def _authentifier(username: str, password: str) -> tuple[bool, str]:
    """Authentifie : PostgreSQL api_users en priorité, sinon fallback demo."""
    if _api_users_table_active():
        ok, role = _authentifier_postgres(username, password)
        if ok:
            return True, role
        # Si la table est active mais les identifiants n'y correspondent pas,
        # on refuse également les comptes demo pour éviter un écart de
        # privilège. On laisse quand même passer UNIQUEMENT si
        # SECURISYS_API_ALLOW_DEMO_FALLBACK=1 est explicitement positionné.
        if os.environ.get("SECURISYS_API_ALLOW_DEMO_FALLBACK", "0") == "1":
            return _authentifier_demo(username, password)
        return False, ""
    return _authentifier_demo(username, password)


def _verifier_token(credentials: HTTPAuthorizationCredentials | None = Depends(_security)) -> dict[str, str]:
    """
    Dépendance FastAPI : valide le JWT présent dans l'en-tête
    ``Authorization: Bearer <token>``.

    Retourne ``{"sub": str, "role_api": str}`` (sous-ensemble du payload).
    Les endpoints protégés peuvent exploiter ``role_api`` pour implémenter
    un contrôle d'accès plus fin (RBAC) : reader (toutes les lectures),
    analyst (lectures + enrichissements), admin (tout).

    Politique :
      - endpoint PUBLIC (sante, auth/*)  → pas appelé ;
      - endpoints SIEM / anti-phishing   → obligatoire SAUF en mode test.

    MODE TEST (contournement automatique) :
      Si ``SECURISYS_AUTH_OPTIONAL=1`` OU exécution sous pytest
      (``PYTEST_CURRENT_TEST``), l'absence de credentials ne lève PAS
      de 401 : on injecte une identité de test par défaut
      ``test_admin / admin`` (configurable via SECURISYS_TEST_SUBJECT /
      SECURISYS_TEST_ROLE).
    """
    # 1) Chemin rapide : module centralisé jwt_auth disponible
    if _JWT_MODULE_DISPONIBLE:
        return _verifier_token_externe(credentials)

    # 2) Fallback local : implémentation identique dans app.py
    #    (rétro-compatibilité si import securisys échoue)
    if credentials is None:
        # --- Mode test optionnel : contournement --------------------------------
        if auth_est_optionnelle():
            return {
                "sub": os.environ.get("SECURISYS_TEST_SUBJECT", "test_admin"),
                "role_api": os.environ.get("SECURISYS_TEST_ROLE", "admin"),
            }
        # --- Mode normal : 401 --------------------------------------------------
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentification requise : en-tête Authorization: Bearer <token>",
            headers={"WWW-Authenticate": "Bearer"},
        )
    from jose import JWTError, jwt
    try:
        payload = jwt.decode(credentials.credentials, _JWT_SECRET, algorithms=[_JWT_ALGORITHM])
        sub: str | None = payload.get("sub")
        role_api: str = str(payload.get("role_api") or "reader")
        if sub is None:
            # Encore une fois : en mode test, un token invalide → fallback
            if auth_est_optionnelle():
                return {
                    "sub": os.environ.get("SECURISYS_TEST_SUBJECT", "test_admin"),
                    "role_api": os.environ.get("SECURISYS_TEST_ROLE", "admin"),
                }
            raise HTTPException(status_code=401, detail="Token JWT invalide (subject absent)")
        return {"sub": sub, "role_api": role_api}
    except JWTError as exc:
        if auth_est_optionnelle():
            return {
                "sub": os.environ.get("SECURISYS_TEST_SUBJECT", "test_admin"),
                "role_api": os.environ.get("SECURISYS_TEST_ROLE", "admin"),
            }
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=f"Token JWT invalide ou expiré : {exc}",
            headers={"WWW-Authenticate": "Bearer"},
        ) from exc


def _creer_token(sub: str, role_api: str = "reader") -> str:
    """Fabrique un JWT signé HS256 avec sub + role_api + exp + iat (+ iss, jti si module externe)."""
    if _JWT_MODULE_DISPONIBLE:
        return _creer_token_externe(sub=sub, role_api=role_api)
    # Fallback local (rétro-compatibilité)
    from jose import jwt
    expire = dt.datetime.now(dt.timezone.utc) + timedelta(minutes=_JWT_TOKEN_EXPIRE_MINUTES)
    claims = {
        "sub": sub,
        "role_api": role_api,
        "exp": expire,
        "iat": dt.datetime.now(dt.timezone.utc),
    }
    return jwt.encode(claims, _JWT_SECRET, algorithm=_JWT_ALGORITHM)


# -- Application FastAPI -------------------------------------------------
app = FastAPI(
    title="Securisys-Demo API",
    description="API REST de la plateforme de sécurisation d'entreprise (démo). "
                "Tous les endpoints hors /api/sante et /api/auth/* sont protégés "
                "par un JWT Bearer — obtenir un token via POST /api/auth/token.",
    version="1.0.0",
)

# CORS durci : par défaut, seules les origines du dashboard local sont
# autorisées. L'origine « * » n'est acceptée que si la variable
# SECURISYS_CORS_ORIGINS est explicitement positionnée à "*".
_AUTH_HEADERS = ["Authorization", "Content-Type", "Accept", "X-Correlation-ID"]
_default_cors_origins = ["http://localhost:8501", "http://127.0.0.1:8501"]
_cors_env = os.environ.get("SECURISYS_CORS_ORIGINS")
if _cors_env is not None:
    _cors_origins = [o.strip() for o in _cors_env.split(",") if o.strip()]
else:
    _cors_origins = _default_cors_origins

app.add_middleware(
    CORSMiddleware,
    allow_origins=_cors_origins,
    allow_credentials=False,
    allow_methods=["GET", "POST"],
    allow_headers=_AUTH_HEADERS,
    expose_headers=["X-Request-ID"],
)

# =====================================================================
#  Rate limiting basique (fenêtre glissante, mémoire vive)
# =====================================================================
import time as _time
from collections import defaultdict as _defaultdict
from fastapi import Request as _Request
from starlette.responses import JSONResponse as _JSONResponse

_RATE_LIMIT_REQUESTS = int(os.environ.get("SECURISYS_RATE_LIMIT_REQUESTS", "60"))
_RATE_LIMIT_WINDOW = int(os.environ.get("SECURISYS_RATE_LIMIT_WINDOW", "60"))
# Endpoints sensibles : limite plus stricte
_SENSITIVE_PATHS = {"/api/auth/token", "/api/phishing/classifier"}
_SENSITIVE_LIMIT = int(os.environ.get("SECURISYS_RATE_LIMIT_SENSITIVE", "10"))

_client_hits: dict[str, list[float]] = _defaultdict(list)


def _client_ip(request: _Request) -> str:
    forwarded = request.headers.get("x-forwarded-for")
    if forwarded:
        return forwarded.split(",")[0].strip()
    return request.client.host if request.client else "unknown"


def _clean_hits(ip: str, now: float) -> None:
    window_start = now - _RATE_LIMIT_WINDOW
    _client_hits[ip] = [t for t in _client_hits[ip] if t > window_start]


@app.middleware("http")
async def rate_limit_middleware(request: _Request, call_next):
    ip = _client_ip(request)
    now = _time.time()
    _clean_hits(ip, now)

    limit = _SENSITIVE_LIMIT if request.url.path in _SENSITIVE_PATHS else _RATE_LIMIT_REQUESTS

    if len(_client_hits[ip]) >= limit:
        return _JSONResponse(
            status_code=429,
            content={"detail": "Trop de requêtes. Veuillez réessayer plus tard."},
            headers={"Retry-After": str(_RATE_LIMIT_WINDOW)},
        )

    _client_hits[ip].append(now)
    response = await call_next(request)
    return response


# =====================================================================
#  Modèles Pydantic (sortie JSON)
# =====================================================================

class Sante(BaseModel):
    """Réponse de l'endpoint /api/sante."""
    statut: str
    bdd: str
    tls: str
    timestamp: str


class Alerte(BaseModel):
    """Un événement de sécurité du journal."""
    horodatage: str
    type_evenement: str
    gravite: int
    utilisateur_id: int | None = None
    description: str | None = None
    utilisateur: str | None = None


class Compte(BaseModel):
    """Ligne de distribution type × gravité."""
    type_evenement: str
    gravite: int
    nombre: int


class Verdict(BaseModel):
    """Verdict du filtre anti-phishing sur un courriel."""
    id: int
    expediteur: str
    destinataire: str
    sujet: str
    label_phishing: str
    probabilite: float
    verdict: str
    site_suspect: str | None = None
    raisons_site: str | None = None


class Rapport(BaseModel):
    """Ligne du rapport de détection d'anomalies."""
    horodatage: str
    utilisateur: str
    action: str
    table_cible: str
    est_anomalie: bool
    score_isolation_forest: float
    alerte_ensemble: bool
    justification: str | None = None


class AuthReponse(BaseModel):
    """Réponse de vérification TOTP."""
    valide: bool
    message: str


class TokenRequest(BaseModel):
    """Corps de requête POST /api/auth/token."""
    username: str
    password: str


class TokenResponse(BaseModel):
    """Corps de réponse POST /api/auth/token."""
    access_token: str
    token_type: str = "bearer"
    expires_in_minutes: int
    subject: str


class RotateKeyRequest(BaseModel):
    """Corps POST /api/admin/rotate-key — rotation AES master key."""
    nouvelle_cle_b64url: str | None = None
    """Nouvelle clé 32 octets base64url. Si None : régénération auto."""
    ancien_cle_b64url: str | None = None
    """Ancienne clé à utiliser pour déchiffrer les tokens avant re-chiffrement.
    Si None : utilisée la variable d'env SECURISYS_MASTER_KEY."""
    token_paths: list[str] | None = None
    """Chemins de token à re-chiffrer. Si None : TOKEN_PATH par défaut."""
    dry_run: bool = False
    """Si True : simule la rotation sans écrire de fichiers."""
    forcer_meme_cle: bool = False
    """Autorise (insecure) de réutiliser la même clé (utile tests)."""


class RotateKeyResult(BaseModel):
    ok: bool
    message: str
    tokens_traités: int = 0
    tokens_en_erreur: int = 0
    details: list[dict[str, Any]] = []
    nouvelle_cle_generee: str | None = None
    dry_run: bool = False


class ChiffrementRequest(BaseModel):
    """POST /api/admin/chiffrer-token — chiffrement idempotent d'un token Gmail."""
    token_path: str | None = None
    """Chemin à chiffrer. Si None : TOKEN_PATH global."""
    backend: str | None = None
    """Forcer backend (dpapi/aes). Si None : backend automatique."""


class ChiffrementResult(BaseModel):
    ok: bool
    message: str
    chemin: str
    format_avant: str
    format_apres: str
    backend_utilise: str


class PurgeRequest(BaseModel):
    """POST /api/admin/purger-tokens — purge TTL."""
    ttl_jours: int = 90
    dry_run: bool = True


class PurgeResult(BaseModel):
    ok: bool
    dry_run: bool
    ttl_jours: int
    tokens_supprimes: int
    tokens_en_erreur: int
    details: list[dict[str, Any]] = []


class PhishingFeedbackRequest(BaseModel):
    """POST /api/feedback/phishing — signalement utilisateur Active Learning."""
    expediteur: str
    sujet: str
    texte_email: str
    verdict_predit_par_modele: str
    """Verdict machine qui était affiché à l'utilisateur (ex: HAMEÇONNAGE)."""
    verdict_corrige_par_utilisateur: str
    """Verdict humain corrigé : SAIN | HAMEÇONNAGE | SUSPECT."""
    probabilite_modele: float
    raisons_utilisateur: str | None = None
    """Champ libre : pourquoi l'utilisateur rejette ce verdict."""
    hash_email: str | None = None
    """SHA-256 optionnel du corps de mail pour dédoublonnage."""


class PhishingFeedbackResponse(BaseModel):
    ok: bool
    id_enregistrement: int
    message: str
    prochain_reentrainement_recommande_jours: int = 30


# =====================================================================
#  Helpers internes
# =====================================================================

def _mdp_correct(username: str, password: str) -> bool:
    """
    Vérifie ``username:password`` contre les comptes de démonstration.
    En production : remplacer par requête PostgreSQL + passlib.verify().
    """
    attendu = _COMPTES_DEMO.get(username)
    if attendu is None:
        return False
    try:
        from passlib.context import CryptContext
        # Si le mot attendu était déjà un hash bcrypt, vérifier par hash ;
        # sinon comparer en clair (phase démo : les comptes sont en clair).
        ctx = CryptContext(schemes=["bcrypt"], deprecated="auto")
        if attendu.startswith("$2b$") or attendu.startswith("$2a$"):
            return bool(ctx.verify(password, attendu))
    except Exception:  # noqa: BLE001
        pass
    # Comparaison temps-constant (évite les attaques par timing).
    import hmac
    return hmac.compare_digest(password, attendu)


# =====================================================================
#  Helpers internes
# =====================================================================

def _cfg():
    """Configuration DB via le module central securisys.db_config."""
    from securisys.db_config import configuration
    return configuration()


def _verifier_db() -> tuple[str, str]:
    """Teste la connexion DB avec TLS verify-full. Retourne (statut, tls)."""
    import psycopg2
    from securisys.db_config import connexion_role
    cfg = _cfg()
    try:
        conn = connexion_role("app_observateur", cfg)
        try:
            with conn.cursor() as cur:
                cur.execute("SELECT 1")
            return "ok", f"verify-full ({cfg.get('sslmode', 'inconnu')})"
        finally:
            conn.close()
    except Exception as exc:
        return "erreur", str(exc)[:120]


def _csv_chemin(*parts: str) -> str:
    return os.path.join(RACINE, *parts)


def _lire_csv(chemin: str, limite: int = 100) -> list[dict[str, Any]]:
    """Lit les N premières lignes d'un CSV en dict, sans pandas (légèreté)."""
    import csv
    if not os.path.isfile(chemin):
        return []
    with open(chemin, "r", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        return [row for _, row in zip(range(limite), reader)]


def _lire_csv_pandas(chemin: str, limite: int = 100):
    """Lit un CSV via pandas (pour les dataframes)."""
    import pandas as pd
    if not os.path.isfile(chemin):
        return pd.DataFrame()
    return pd.read_csv(chemin, nrows=limite, encoding="utf-8")


# =====================================================================
#  Endpoints
# =====================================================================

@app.get("/api/sante", response_model=Sante, tags=["système"])
def sante():
    """
    Health check : vérifie la connexion DB (TLS verify-full) et retourne
    l'état de la plateforme. Utilisable comme endpoint de monitoring.
    """
    statut_bdd, tls_info = _verifier_db()
    return Sante(
        statut="ok" if statut_bdd == "ok" else "dégradé",
        bdd=statut_bdd,
        tls=tls_info,
        timestamp=dt.datetime.now(dt.timezone.utc).isoformat(),
    )


@app.get("/api/alertes", response_model=list[Alerte], tags=["SIEM"])
def alertes(
    limite: int = Query(50, ge=1, le=500, description="Nombre max d'alertes"),
    _sub: str = Depends(_verifier_token),
):
    """
    Dernières alertes ALERTE_ANOMALIE du journal security_events.
    Lecture via app_observateur (append-only, rôle de moindre privilège).

    Authentification requise : JWT Bearer via POST /api/auth/token.
    """
    from lecture_siem import interroger_journal
    cfg = _cfg()
    try:
        df = interroger_journal(cfg, "ALERTE_ANOMALIE", limite)
    except Exception as exc:
        raise HTTPException(status_code=503, detail=f"Base injoignable : {exc}")
    if df.empty:
        return []
    df["horodatage"] = df["horodatage"].astype(str)
    df["utilisateur_id"] = df["utilisateur_id"].apply(
        lambda v: None if pd.isna(v) or str(v) == "nan" else int(v))
    df["utilisateur"] = df["utilisateur"].apply(
        lambda v: None if pd.isna(v) or str(v) == "nan" else str(v))
    return df.to_dict(orient="records")


@app.get("/api/journal", response_model=list[Alerte], tags=["SIEM"])
def journal(
    type_evenement: str | None = Query(None, description="Filtrer par type (optionnel)"),
    limite: int = Query(50, ge=1, le=500),
    _sub: str = Depends(_verifier_token),
):
    """
    Journal complet de security_events (tous types).
    Permet de visualiser les événements système en plus des alertes SOC.

    Authentification requise : JWT Bearer via POST /api/auth/token.
    """
    from lecture_siem import interroger_journal
    cfg = _cfg()
    try:
        df = interroger_journal(cfg, type_evenement, limite)
    except Exception as exc:
        raise HTTPException(status_code=503, detail=f"Base injoignable : {exc}")
    if df.empty:
        return []
    df["horodatage"] = df["horodatage"].astype(str)
    df["utilisateur_id"] = df["utilisateur_id"].apply(
        lambda v: None if pd.isna(v) or str(v) == "nan" else int(v))
    df["utilisateur"] = df["utilisateur"].apply(
        lambda v: None if pd.isna(v) or str(v) == "nan" else str(v))
    return df.to_dict(orient="records")


@app.get("/api/integrite", tags=["SIEM"])
def integrite(_sub: str = Depends(_verifier_token)):
    """
    Vérifie l'intégrité de la chaîne de hachage immuable du journal
    (les ALERTE_ANOMALIE). Retourne un booléen + le détail.

    Authentification requise : JWT Bearer via POST /api/auth/token.
    """
    from alertes_siem import verifier_hachage
    cfg = _cfg()
    try:
        ok = verifier_hachage(cfg, silencieux=True)
    except Exception as exc:
        raise HTTPException(status_code=503,
                            detail=f"Base injoignable : {exc}")
    return {"integrite": ok}


@app.get("/api/comptes", response_model=list[Compte], tags=["SIEM"])
def comptes(_sub: str = Depends(_verifier_token)):
    """
    Distribution type_evenement × gravité du journal security_events.
    Utile pour alimenter des tableaux de bord ou des graphiques temps réel.

    Authentification requise : JWT Bearer via POST /api/auth/token.
    """
    from lecture_siem import comptes as comptes_df
    cfg = _cfg()
    try:
        df = comptes_df(cfg)
    except Exception as exc:
        raise HTTPException(status_code=503, detail=f"Base injoignable : {exc}")
    if df.empty:
        return []
    return df.to_dict(orient="records")


@app.get("/api/verdicts", response_model=list[Verdict], tags=["anti-phishing"])
def verdicts(
    limite: int = Query(100, ge=1, le=1000, description="Nombre max de verdicts"),
    _sub: str = Depends(_verifier_token),
):
    """
    Verdicts du filtre anti-phishing sur le corpus de courriels simulés.
    Source : email_security/data/verdicts.csv (généré par predict.py).

    Authentification requise : JWT Bearer via POST /api/auth/token.
    """
    chemin = _csv_chemin("email_security", "data", "verdicts.csv")
    lignes = _lire_csv(chemin, limite)
    resultats = []
    for row in lignes:
        resultats.append(Verdict(
            id=int(row.get("id", 0)),
            expediteur=row.get("expediteur", ""),
            destinataire=row.get("destinataire", ""),
            sujet=row.get("sujet", ""),
            label_phishing=row.get("label_phishing", ""),
            probabilite=float(row.get("probabilite", 0.0)),
            verdict=row.get("verdict", ""),
            site_suspect=row.get("site_suspect") or None,
            raisons_site=row.get("raisons_site") or None,
        ))
    return resultats


@app.get("/api/rapport", response_model=list[Rapport], tags=["détection"])
def rapport(
    limite: int = Query(100, ge=1, le=1000, description="Nombre max de lignes"),
    _sub: str = Depends(_verifier_token),
):
    """
    Rapport de détection d'anomalies (Isolation Forest + playbook SIEM).
    Source : ai_modules/anomaly_detection/data/anomalies_detectees.csv.

    Authentification requise : JWT Bearer via POST /api/auth/token.
    """
    chemin = _csv_chemin("ai_modules", "anomaly_detection", "data",
                         "anomalies_detectees.csv")
    lignes = _lire_csv(chemin, limite)
    resultats = []
    for row in lignes:
        resultats.append(Rapport(
            horodatage=row.get("horodatage", ""),
            utilisateur=row.get("utilisateur", ""),
            action=row.get("action", ""),
            table_cible=row.get("table_cible", ""),
            est_anomalie=row.get("est_anomalie", "0") in ("1", "True", "true"),
            score_isolation_forest=float(row.get("score_isolation_forest", 0.0)),
            alerte_ensemble=row.get("alerte_ensemble", "0") in ("1", "True", "true"),
            justification=row.get("justification") or None,
        ))
    return resultats


# =====================================================================
#  Active Learning — POST feedback utilisateur sur verdict phishing
# =====================================================================

_CHEMIN_FEEDBACK = os.path.join(RACINE, "email_security", "data", "user_feedback.csv")
_COLONNES_FEEDBACK = [
    "id", "horodatage_iso",
    "expediteur", "sujet", "texte_email",
    "verdict_predit_par_modele", "verdict_corrige_par_utilisateur",
    "probabilite_modele", "raisons_utilisateur", "hash_email",
    "auteur_feedback",
]


def _assurer_fichier_feedback() -> None:
    """Crée user_feedback.csv avec en-tête si le fichier n'existe pas."""
    if not os.path.exists(_CHEMIN_FEEDBACK):
        os.makedirs(os.path.dirname(_CHEMIN_FEEDBACK), exist_ok=True)
        pd.DataFrame(columns=_COLONNES_FEEDBACK).to_csv(_CHEMIN_FEEDBACK, index=False,
                                                         encoding="utf-8")


def _prochain_id_feedback() -> int:
    _assurer_fichier_feedback()
    try:
        df = pd.read_csv(_CHEMIN_FEEDBACK, encoding="utf-8")
        if df.empty or "id" not in df.columns:
            return 1
        return int(df["id"].astype(int).max()) + 1
    except Exception:
        return 1


@app.post("/api/feedback/phishing",
          response_model=PhishingFeedbackResponse,
          tags=["anti-phishing", "active-learning"])
def soumettre_feedback_phishing(
    req: PhishingFeedbackRequest,
    creds: dict[str, str] = Depends(_verifier_token),
):
    """
    🟡 Active Learning — signalement utilisateur sur un verdict de
    filtre anti-phishing.

    **Cas d'usage typique** :
      - L'utilisateur clique *« Ce n'est pas du phishing »* (FP).
      - L'analyste SOC clique *« C'est du phishing non bloqué »* (FN).

    **Persistance** :
      - Écrit dans ``email_security/data/user_feedback.csv``
      - À chaque ré-entraînement (recommandé: ~30 jours dès que > 50 signaux),
        ces lignes sont ajoutées à ``emails_2026.csv`` pour améliorer le modèle.

    **Authentification** : JWT Bearer (tout rôle ``reader`` / ``analyst`` / ``admin``).
    """
    verdicts_ok = {"SAIN", "HAMEÇONNAGE", "SUSPECT"}
    v = str(req.verdict_corrige_par_utilisateur or "").strip()
    if v not in verdicts_ok:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=f"verdict_corrige_par_utilisateur doit être dans {verdicts_ok}",
        )
    vp = str(req.verdict_predit_par_modele or "").strip()
    if vp and vp not in verdicts_ok:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=f"verdict_predit_par_modele invalide (attendu: {verdicts_ok} ou vide)",
        )
    if not str(req.texte_email or "").strip():
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="texte_email est obligatoire.",
        )
    _assurer_fichier_feedback()
    nouvel_id = _prochain_id_feedback()
    horo_utc = dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")
    auteur = creds.get("sub", "inconnu")

    nouvelle_ligne = pd.DataFrame([{
        "id": nouvel_id,
        "horodatage_iso": horo_utc,
        "expediteur": (req.expediteur or "")[:255],
        "sujet": (req.sujet or "")[:255],
        "texte_email": req.texte_email,
        "verdict_predit_par_modele": vp,
        "verdict_corrige_par_utilisateur": v,
        "probabilite_modele": float(req.probabilite_modele or 0.0),
        "raisons_utilisateur": (req.raisons_utilisateur or "")[:1000],
        "hash_email": (req.hash_email or "")[:128],
        "auteur_feedback": auteur,
    }])
    nouvelle_ligne.to_csv(_CHEMIN_FEEDBACK, mode="a", header=False, index=False,
                          encoding="utf-8")

    # Compteur indicatif : combien de feedback en attente de réintégration ?
    try:
        df = pd.read_csv(_CHEMIN_FEEDBACK, encoding="utf-8")
        en_attente = int(len(df))
    except Exception:
        en_attente = nouvel_id

    return PhishingFeedbackResponse(
        ok=True,
        id_enregistrement=nouvel_id,
        message=(
            f"Feedback enregistré #{nouvel_id}. "
            f"File active learning : {en_attente} signalement(s) en attente. "
            f"Recommandation ré-entraînement : dès que > 50 signaux, "
            f"intégrer le corpus et lancer retrain."
        ),
    )


@app.get("/api/feedback/phishing", tags=["anti-phishing", "active-learning"])
def lister_feedback_phishing(
    limite: int = Query(100, ge=1, le=1000, description="Nombre max de lignes"),
    seulement_en_attente: bool = Query(False,
        description="Si True : ne retourne que les feedbacks > SEUIL réentraînement"),
    _sub: str = Depends(_verifier_token),
):
    """Consulte les signalements utilisateur en attente pour l'Active Learning."""
    _assurer_fichier_feedback()
    df = pd.read_csv(_CHEMIN_FEEDBACK, encoding="utf-8")
    if seulement_en_attente:
        # SEUIL métier : > 0.70 FP ou < 0.30 FN = priorité haute
        fp_prioritaire = (
            (df["verdict_predit_par_modele"] == "HAMEÇONNAGE")
            & (df["verdict_corrige_par_utilisateur"] == "SAIN")
            & (df["probabilite_modele"] >= 0.70)
        )
        fn_prioritaire = (
            (df["verdict_predit_par_modele"].isin(["SAIN", "SUSPECT"]))
            & (df["verdict_corrige_par_utilisateur"] == "HAMEÇONNAGE")
            & (df["probabilite_modele"] <= 0.30)
        )
        df = df[fp_prioritaire | fn_prioritaire]
    df = df.sort_values("id", ascending=False).head(limite)
    return df.to_dict(orient="records")


# =====================================================================
#  Auth — POST /api/auth/verify (D1 : garde TOTP) + /api/auth/token
# =====================================================================

@app.post("/api/auth/token", response_model=TokenResponse, tags=["authentification"])
def auth_creer_token(req: TokenRequest):
    """
    Échange ``username:password`` contre un JWT Bearer HS256 valide
    ``SECURISYS_JWT_TTL_MIN`` minutes (par défaut 60).

    Compte démo (EN PROD : remplacer par table users + bcrypt) :
      ``admin_demo`` / ``admin_soc_demo_2026``

    Pour appeler les endpoints sécurisés :
      ``Authorization: Bearer <access_token>``
    """
    if not _mdp_correct(req.username, req.password):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Identifiants invalides.",
            headers={"WWW-Authenticate": "Bearer"},
        )
    token = _creer_token(req.username)
    return TokenResponse(
        access_token=token,
        token_type="bearer",
        expires_in_minutes=_JWT_TOKEN_EXPIRE_MINUTES,
        subject=req.username,
    )


@app.post("/api/auth/verify", response_model=AuthReponse, tags=["authentification"])
def auth_verifier_token(code_totp: str = Query(..., description="Code TOTP à 6 chiffres")):
    """
    Vérifie un code TOTP contre le secret de l'administrateur démo.
    Retourne {'valide': true/false, 'message': '...' }.
    Usage : protéger des endpoints admin (seed, purge, cycle).
    """
    try:
        from mfa_totp import secret_depuis_fichier, verifier_code
        try:
            secret = secret_depuis_fichier()
        except FileNotFoundError:
            raise HTTPException(
                status_code=503,
                detail="Secret TOTP admin absent. Provisionnez-le : "
                       "python auth/mfa_totp.py --init",
            )
        valide = verifier_code(secret, code_totp)
        return AuthReponse(
            valide=valide,
            message="Code TOTP valide." if valide else "Code TOTP invalide ou expiré.",
        )
    except ImportError:
        raise HTTPException(status_code=500, detail="Module mfa_totp indisponible.")
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Erreur vérification TOTP : {exc}")


# =====================================================================
#  🆕 SEPT 2026 — Modèles Pydantic pour endpoints DYNAMIQUES
# =====================================================================

class ClassifierEmailRequest(BaseModel):
    """Corps pour /api/phishing/classifier (classement 1 email + GSB/VT)."""
    expediteur: str = ""
    sujet: str = ""
    corps_ou_texte: str = ""
    spf: str | None = None   # "pass" | "fail" | "none" | None
    dkim: str | None = None
    dmarc: str | None = None
    utiliser_safe_browsing: bool = True
    utiliser_virustotal: bool = True


class TermeVotant(BaseModel):
    terme: str
    poids: float


class ClassifierEmailResponse(BaseModel):
    probabilite_ml_brute: float
    verdict_ml_initial: str
    signal_domaine_marque: bool
    gsb_menace: bool | None
    vt_malveillant: bool | None
    verdict_final: str
    commentaire: str
    termes_votants: list[TermeVotant]
    liens_detectes: list[str]
    erreurs_services_externes: list[str]


class ClassifierUrlRequest(BaseModel):
    url: str
    utiliser_safe_browsing: bool = True
    utiliser_virustotal: bool = True


class ClassifierUrlResponse(BaseModel):
    url: str
    gsb_menace: bool | None
    vt_malveillant: bool | None
    detail_gsb: dict | None = None
    detail_vt: dict | None = None
    erreurs: list[str]


class DashboardSummaryResponse(BaseModel):
    """Agrégé KPI temps réel utilisé par Streamlit dashboard."""
    generated_at: str
    api_sante: dict
    nb_alertes_siem: int
    nb_hameconnages_bloques: int
    nb_verdicts_sain: int
    nb_verdicts_suspect: int
    nb_verdicts_hameconnage: int
    nb_feedback_active_learning: int
    fichiers_disponibles: list[str]
    config_secrets: dict


# =====================================================================
#  🆕 SEPT 2026 — Helpers internes : chargeurs paresseux ML + agrégateurs
# =====================================================================

_MODELE_ML = None
_VECTORISEUR_ML = None


def _charger_ml():
    """Charge (1 seule fois) joblib model.pkl + vectorizer.pkl."""
    global _MODELE_ML, _VECTORISEUR_ML
    if _MODELE_ML is None or _VECTORISEUR_ML is None:
        try:
            import joblib as _joblib
            base_phish = os.path.join(RACINE, "email_security", "phishing_classifier")
            _MODELE_ML = _joblib.load(os.path.join(base_phish, "model.pkl"))
            _VECTORISEUR_ML = _joblib.load(os.path.join(base_phish, "vectorizer.pkl"))
        except Exception as exc:
            raise HTTPException(status_code=503,
                                detail=f"Modeles anti-phishing absents ou corrompus: {exc}")
    return _MODELE_ML, _VECTORISEUR_ML


def _stats_verdicts_csv(limite: int = 1000) -> dict[str, int]:
    """Compte SAIN / SUSPECT / HAMEÇONNAGE dans verdicts.csv."""
    chemin = _csv_chemin("email_security", "data", "verdicts.csv")
    df = _lire_csv_pandas(chemin, limite=limite)
    if df.empty or "verdict" not in df.columns:
        return {"SAIN": 0, "SUSPECT": 0, "HAMEÇONNAGE": 0}
    vc = df["verdict"].astype(str).value_counts().to_dict()
    return {
        "SAIN": int(vc.get("SAIN", 0)),
        "SUSPECT": int(vc.get("SUSPECT", 0)),
        "HAMEÇONNAGE": int(vc.get("HAMEÇONNAGE", 0)) + int(vc.get("HAMECONNAGE", 0)),
    }


def _compter_lignes_csv(relatif_parts: tuple, limite: int = 2000) -> int:
    chemin = _csv_chemin(*relatif_parts)
    if not os.path.exists(chemin):
        return 0
    df = _lire_csv_pandas(chemin, limite=limite)
    return int(len(df))


# =====================================================================
#  🆕 SEPT 2026 — Endpoints DYNAMIQUES temps-réel
# =====================================================================

@app.get("/api/summary", response_model=DashboardSummaryResponse, tags=["tableau-de-bord"])
def summary_dashboard(_sub: str = Depends(_verifier_token)):
    """
    Agrégé KPI temps-réel pour le dashboard Streamlit :
      • santé API + DB
      • compteurs SIEM et anti-phishing
      • état fichiers CSV + clés API (présentes/absentes, jamais la clé en clair)
    """
    statut_bdd, tls_info = _verifier_db()
    sante = {
        "statut": "ok" if statut_bdd == "ok" else "dégradé",
        "bdd": statut_bdd,
        "tls": tls_info,
    }
    stats_ver = _stats_verdicts_csv()
    nb_ham = stats_ver["HAMEÇONNAGE"]
    # --- Compteurs SIEM détaillés (compat dashboard historique) ---
    nb_siem = 0
    nb_siem_if = 0
    nb_siem_playbook = 0
    try:
        from securisys.db_config import configuration as _cfg
        from lecture_siem import interroger_journal
        df_siem = interroger_journal(_cfg(), "ALERTE_ANOMALIE", 1000)
        nb_siem = int(len(df_siem))
        if "alerte_forest" in df_siem.columns:
            nb_siem_if = int((df_siem["alerte_forest"].astype(str).isin(("1", "True", "true"))).sum())
        if "alerte_playbook" in df_siem.columns:
            nb_siem_playbook = int((df_siem["alerte_playbook"].astype(str).isin(("1", "True", "true"))).sum())
    except Exception:
        chemin_siem = _csv_chemin("ai_modules", "anomaly_detection", "data", "anomalies_detectees.csv")
        df_siem_local = _lire_csv_pandas(chemin_siem, limite=5000)
        if not df_siem_local.empty:
            nb_siem = int((df_siem_local["alerte_ensemble"].astype(str).isin(("1", "True", "true")).sum())
                         if "alerte_ensemble" in df_siem_local.columns else len(df_siem_local))
            if "alerte_forest" in df_siem_local.columns:
                nb_siem_if = int((df_siem_local["alerte_forest"].astype(str).isin(("1", "True", "true"))).sum())
            if "alerte_playbook" in df_siem_local.columns:
                nb_siem_playbook = int((df_siem_local["alerte_playbook"].astype(str).isin(("1", "True", "true"))).sum())
    # --- Compteurs anti-phishing étendus (rappel + attaques réelles) ---
    ph_attaques_reelles: int | None = None
    ph_rappel: float | None = None
    try:
        from mesures import nb_attaques_reelles as _nar, rappel as _rappel
        chemin_v = _csv_chemin("email_security", "data", "verdicts.csv")
        df_v = _lire_csv_pandas(chemin_v, limite=2000)
        if not df_v.empty and "label_phishing" in df_v.columns:
            ph_attaques_reelles = int(_nar(df_v))
            ph_rappel = float(_rappel(df_v))
    except Exception:
        pass
    try:
        _assurer_fichier_feedback()
        fdb = pd.read_csv(_CHEMIN_FEEDBACK, encoding="utf-8")
        nb_feedback = int(len(fdb))
    except Exception:
        nb_feedback = 0

    fichiers: list[str] = []
    for rel in [
        ("ai_modules", "anomaly_detection", "data", "anomalies_detectees.csv"),
        ("ai_modules", "anomaly_detection", "data", "logs_scores.csv"),
        ("ai_modules", "anomaly_detection", "data", "lot_nouveau.csv"),
        ("email_security", "data", "verdicts.csv"),
        ("email_security", "data", "emails_2026.csv"),
    ]:
        if os.path.exists(_csv_chemin(*rel)):
            fichiers.append("/".join(rel))
    # config_secrets : présente ? clés présentes ? (JAMAIS les clés en clair)
    try:
        import config_secrets as cs
        cs_diag = cs.diagnostics()
    except Exception:
        cs_diag = {"dotenv_loaded": False, "VT_API_KEY": False, "GSB_API_KEY": False}

    base = DashboardSummaryResponse(
        generated_at=dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
        api_sante=sante,
        nb_alertes_siem=nb_siem,
        nb_hameconnages_bloques=nb_ham,
        nb_verdicts_sain=stats_ver["SAIN"],
        nb_verdicts_suspect=stats_ver["SUSPECT"],
        nb_verdicts_hameconnage=nb_ham,
        nb_feedback_active_learning=nb_feedback,
        fichiers_disponibles=fichiers,
        config_secrets=cs_diag,
    )
    payload = base.model_dump()
    # --- Alias compatibilité dashboard Streamlit (rétrocompatible : ajouts, pas suppressions) ---
    payload["siem_total_alertes"] = nb_siem
    payload["siem_isolation_forest"] = nb_siem_if
    payload["siem_playbook"] = nb_siem_playbook
    payload["phish_hameconnages"] = nb_ham
    payload["phish_attaques_reelles"] = ph_attaques_reelles
    payload["phish_rappel"] = ph_rappel
    return payload


@app.get("/api/phishing/stats", tags=["anti-phishing"])
def stats_verdicts(
    limite: int = Query(1000, ge=1, le=10000),
    _sub: str = Depends(_verifier_token),
):
    """Répartition temps-réel SAIN/SUSPECT/HAMEÇONNAGE + top 10 expéditeurs les plus bloqués."""
    chemin = _csv_chemin("email_security", "data", "verdicts.csv")
    df = _lire_csv_pandas(chemin, limite=limite)
    stats = _stats_verdicts_csv(limite)
    if df.empty or "verdict" not in df.columns:
        return {"stats": stats, "top_bloques": []}
    masque_ham = df["verdict"].astype(str).str.startswith(("HAM", "HAMEC"))
    top = (
        df[masque_ham]["expediteur"].astype(str).value_counts().head(10)
        .rename_axis("expediteur").reset_index(name="occurrences")
    )
    return {"stats": stats, "top_bloques": top.to_dict(orient="records")}


@app.get("/api/phishing/distribution", tags=["anti-phishing"])
def distribution_probabilites(
    limite: int = Query(2000, ge=1, le=10000),
    _sub: str = Depends(_verifier_token),
):
    """Distribution des probabilités ML brute (10 bins) — pour histogramme dashboard."""
    chemin = _csv_chemin("email_security", "data", "verdicts.csv")
    df = _lire_csv_pandas(chemin, limite=limite)
    if df.empty or "probabilite" not in df.columns:
        return {"bins": [], "counts": []}
    probs = pd.to_numeric(df["probabilite"], errors="coerce").dropna()
    counts, bins = pd.cut(probs, bins=[0, 0.1, 0.2, 0.3, 0.4, 0.5, 0.6, 0.7, 0.8, 0.9, 1.0], include_lowest=True, retbins=True)
    vc = counts.value_counts(sort=False)
    result_bins = []
    result_counts = []
    for interval, count in zip(vc.index.tolist(), vc.tolist()):
        result_bins.append(f"{interval.left:.1f}-{interval.right:.1f}")
        result_counts.append(int(count))
    return {"bins": result_bins, "counts": result_counts}


@app.post("/api/phishing/classifier",
          response_model=ClassifierEmailResponse, tags=["anti-phishing"])
def classifier_un_email(
    req: ClassifierEmailRequest,
    _sub: str = Depends(_verifier_token),
):
    """
    Classement 1 email EN TEMPS REEL :
      ML (TF-IDF + LogReg) → règles domaine → Google Safe Browsing v5 → VirusTotal.
    Garde ESCALADE-UNIQUEMENT : signaux externes ne font que MONTER le verdict.
    """
    import re as _re
    from extractors import tous_les_liens, extraire_texte_visible, nettoyer_url
    import email_security.phishing_classifier.regles_domaines as rd
    from agrégateur import _agreger_verdicts

    modele, vectoriseur = _charger_ml()
    texte = " ".join([
        req.sujet or "",
        req.corps_ou_texte or "",
    ]).strip()
    tv = extraire_texte_visible(texte)
    # ML
    vec = vectoriseur.transform([tv])
    proba = float(modele.predict_proba(vec)[0, 1])
    coefs = list(modele.coef_[0])
    noms = list(vectoriseur.get_feature_names_out())
    top = sorted(
        [(noms[col], float(coefs[col]))
         for _, col, _ in zip(vec.tocoo().row, vec.tocoo().col, vec.tocoo().data)],
        key=lambda t: t[1], reverse=True,
    )[:8]
    # Verdict ML + règles domaine
    from email_security.phishing_classifier.predict import verdict as _verdict_fn
    verdict_ml = _verdict_fn(proba)
    signal_rd = rd.analyser(tv)
    marque = bool(signal_rd.get("marque", False))
    # Liens
    liens_detectes = [nettoyer_url(l) for l in tous_les_liens(tv) if l]

    gsb_menace: bool | None = None
    vt_malveillant: bool | None = None
    erreurs_ext: list[str] = []

    if liens_detectes:
        if req.utiliser_safe_browsing:
            try:
                from safe_browsing_v5 import verifier_urls
                r_gsb = verifier_urls(liens_detectes)
                gsb_menace = bool(r_gsb.get("menace", False))
                if r_gsb.get("erreur"):
                    erreurs_ext.append(f"GSB: {r_gsb['erreur']}")
            except Exception as exc:
                erreurs_ext.append(f"GSB: {type(exc).__name__}: {exc}")
        if req.utiliser_virustotal:
            try:
                from virustotal_checker import urls_liste
                r_vt = urls_liste(liens_detectes)
                vt_malveillant = bool(r_vt.get("malveillant", False))
                if r_vt.get("erreur"):
                    erreurs_ext.append(f"VT: {r_vt['erreur']}")
            except Exception as exc:
                erreurs_ext.append(f"VT: {type(exc).__name__}: {exc}")

    # Agrégat FINAL : rétro-compatible, avec signaux externes
    agr = _agreger_verdicts(
        probabilite=proba,
        signal_domaine_marque=marque,
        alerte_forest=False,
        alerte_playbook=False,
        gsb_menace=gsb_menace,
        vt_malveillant=vt_malveillant,
    )
    return ClassifierEmailResponse(
        probabilite_ml_brute=proba,
        verdict_ml_initial=verdict_ml,
        signal_domaine_marque=marque,
        gsb_menace=gsb_menace,
        vt_malveillant=vt_malveillant,
        verdict_final=agr["verdict"],
        commentaire=agr["commentaire"],
        termes_votants=[TermeVotant(terme=t, poids=p) for t, p in top],
        liens_detectes=liens_detectes,
        erreurs_services_externes=erreurs_ext,
    )


@app.post("/api/phishing/check-url",
          response_model=ClassifierUrlResponse, tags=["anti-phishing"])
def check_url_externe(
    req: ClassifierUrlRequest,
    _sub: str = Depends(_verifier_token),
):
    """Vérifie 1 URL contre GSB v5 + VT v3."""
    if not req.url:
        raise HTTPException(status_code=422, detail="url obligatoire.")
    gsb_menace: bool | None = None
    vt_malveillant: bool | None = None
    detail_gsb: dict | None = None
    detail_vt: dict | None = None
    erreurs: list[str] = []

    if req.utiliser_safe_browsing:
        try:
            from safe_browsing_v5 import verifier_une_url
            r = verifier_une_url(req.url)
            gsb_menace = bool(r.get("menace", False))
            detail_gsb = {k: v for k, v in r.items() if k != "menace"}
            if r.get("erreur"):
                erreurs.append(f"GSB: {r['erreur']}")
        except Exception as exc:
            erreurs.append(f"GSB: {type(exc).__name__}: {exc}")
    if req.utiliser_virustotal:
        try:
            from virustotal_checker import scanner_url
            r = scanner_url(req.url)
            vt_malveillant = bool(r.get("malveillant", False))
            detail_vt = {
                "nb_moteurs_malveillants": r.get("nb_moteurs_malveillants", 0),
                "nb_moteurs_total": r.get("nb_moteurs_total", 0),
                "erreur": r.get("erreur"),
            }
            if r.get("erreur"):
                erreurs.append(f"VT: {r['erreur']}")
        except Exception as exc:
            erreurs.append(f"VT: {type(exc).__name__}: {exc}")
    return ClassifierUrlResponse(
        url=req.url,
        gsb_menace=gsb_menace,
        vt_malveillant=vt_malveillant,
        detail_gsb=detail_gsb,
        detail_vt=detail_vt,
        erreurs=erreurs,
    )


@app.post("/api/phishing/run-pipeline-csv", tags=["anti-phishing"])
def lancer_pipeline_csv(
    limite: int = Query(50, ge=1, le=300),
    auth_mode: str = Query("demo", pattern="^(demo|gmail)$"),
    _sub: str = Depends(_verifier_token),
):
    """Lance le pipeline de classification sur le corpus CSV (mode demo) ou Gmail (si configuré)."""
    try:
        # On réutilise le code du dashboard (même helpers) pour garantir l'uniformité.
        sys.path.insert(0, os.path.join(RACINE, "dashboard"))
        if auth_mode == "gmail":
            from app import _run_gmail_oauth_pipeline as _run
        else:
            from app import _run_gmail_demo_pipeline as _run
        result = _run(limite)
        # Nettoyer les sets pour JSON (non sérialisable)
        if "details" in result:
            for k, v in list(result["details"].items()):
                if isinstance(v, dict):
                    for kk, vv in list(v.items()):
                        if isinstance(vv, (set, frozenset)):
                            result["details"][k][kk] = list(vv)
        return {"ok": True, **result}
    except Exception as exc:
        raise HTTPException(status_code=500,
                            detail=f"Pipeline echoue: {type(exc).__name__}: {exc}")


@app.get("/api/siem/stats", tags=["SIEM"])
def siem_stats(_sub: str = Depends(_verifier_token)):
    """Compteurs SIEM : nb alertes par type, par gravité, top utilisateurs."""
    chemin_rapport = _csv_chemin("ai_modules", "anomaly_detection", "data",
                                 "anomalies_detectees.csv")
    df = _lire_csv_pandas(chemin_rapport, limite=5000)
    if df.empty:
        return {"par_action": [], "top_utilisateurs": [], "nb_alertes": 0}
    par_action = (
        df["action"].astype(str).value_counts().head(12)
        .rename_axis("action").reset_index(name="nombre").to_dict(orient="records")
    )
    top_users = (
        df["utilisateur"].astype(str).value_counts().head(10)
        .rename_axis("utilisateur").reset_index(name="nombre").to_dict(orient="records")
    )
    nb = int((df["alerte_ensemble"].astype(str).isin(("1", "True", "true")).sum())
             if "alerte_ensemble" in df else len(df))
    return {"par_action": par_action,
            "top_utilisateurs": top_users,
            "nb_alertes": nb}


@app.get("/api/config/etat-cles", tags=["système"])
def etat_cles_api(_sub: str = Depends(_verifier_token)):
    """État (présente/absente) des clés Safe Browsing + VirusTotal (JAMAIS les valeurs)."""
    try:
        import config_secrets as cs
        return {"ok": True, **cs.diagnostics()}
    except Exception as exc:
        return {"ok": False, "erreur": f"{type(exc).__name__}: {exc}"}


# =====================================================================
#  Helpers d'autorisation admin (reuse endpoints /api/admin/*)
# =====================================================================

def _exiger_role_admin(auth: dict[str, str] = Depends(_verifier_token)) -> dict[str, str]:
    """Dépendance FastAPI : rejette HTTP 403 si le JWT n'a PAS ``role_api == 'admin'``."""
    role = auth.get("role_api", "")
    if role != "admin":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Accès réservé aux administrateurs (role_api='{role}' fourni).",
        )
    return auth


# =====================================================================
#  Administration — endpoints /api/admin/* (réservé role admin)
# =====================================================================

@app.get("/api/admin/etat-token", tags=["admin"], response_model=dict)
def admin_etat_token_gmail(
    _admin: dict[str, str] = Depends(_exiger_role_admin),
):
    """
    Diagnostic complet du token Gmail OAuth2 :
    chemin, existe, format détecté (clair/dpapi/aes), backend actif,
    métriques d'usage (last_access, access_count), verdict purge TTL 90j.
    """
    from securisys.auth_gmail import etat_chiffrement_token, TOKEN_PATH
    diag_chiffrement = etat_chiffrement_token()
    try:
        from securisys.token_audit import statut_utilisation_token
        usage = statut_utilisation_token(TOKEN_PATH)
    except Exception as exc:
        usage = {"erreur": f"{type(exc).__name__}: {exc}"}
    return {
        "chiffrement": diag_chiffrement,
        "utilisation": usage,
    }


@app.post(
    "/api/admin/chiffrer-token",
    tags=["admin"],
    response_model=ChiffrementResult,
)
def admin_chiffrer_token(
    req: ChiffrementRequest,
    _admin: dict[str, str] = Depends(_exiger_role_admin),
):
    """
    Chiffrement **idempotent** d'un token Gmail OAuth2 :
      - déjà chiffré → retourne le statut (pas de double-chiffrement)
      - en clair → chiffre selon backend automatique (DPAPI par défaut Windows)

    Utile pour le bouton dashboard « Sécuriser ce token MAINTENANT ».
    """
    from securisys.auth_gmail import (
        TOKEN_PATH,
        _detecter_format_token,
        _choisir_backend_chiffrement,
        _chiffrer_enveloppe_dpapi_inplace,
        _chiffrer_enveloppe_aes_inplace,
        CHIFFREMENT_TOKEN_ACTIVE,
    )
    from pathlib import Path

    chemin = Path(req.token_path or TOKEN_PATH)
    if not chemin.exists():
        raise HTTPException(status_code=404, detail=f"Fichier token introuvable : {chemin}")

    format_avant = _detecter_format_token(chemin)
    backend = req.backend or _choisir_backend_chiffrement()
    backend_utilise = backend

    # Déjà chiffré → idempotent (succès + format_apres == format_avant)
    if format_avant in ("dpapi", "aes"):
        return ChiffrementResult(
            ok=True,
            message="Token déjà chiffré (opération idempotente) — aucune modification.",
            chemin=str(chemin.resolve()),
            format_avant=format_avant,
            format_apres=format_avant,
            backend_utilise=backend_utilise,
        )

    if format_avant == "inconnu":
        raise HTTPException(
            status_code=400,
            detail="Format du fichier indéchiffrable : ni JSON legacy valide, ni en-tête DPAPI/AES.",
        )

    if not CHIFFREMENT_TOKEN_ACTIVE:
        raise HTTPException(
            status_code=400,
            detail="Chiffrement désactivé (SECURISYS_TOKEN_ENCRYPT=0). "
                   "Positionnez SECURISYS_TOKEN_ENCRYPT=1 avant d'appeler cet endpoint.",
        )

    if backend == "desactive":
        raise HTTPException(
            status_code=400,
            detail="Aucun backend de chiffrement disponible. "
                   "Vérifiez pywin32 (DPAPI) OU définissez SECURISYS_MASTER_KEY (AES).",
        )

    # Effectif : chiffrer
    try:
        if backend == "dpapi":
            _chiffrer_enveloppe_dpapi_inplace(chemin)
        elif backend == "aes":
            _chiffrer_enveloppe_aes_inplace(chemin)
        else:
            raise ValueError(f"Backend inconnu: {backend}")
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Échec chiffrement : {type(exc).__name__}: {exc}")

    format_apres = _detecter_format_token(chemin)
    return ChiffrementResult(
        ok=True,
        message="Token chiffré avec succès.",
        chemin=str(chemin.resolve()),
        format_avant=format_avant,
        format_apres=format_apres,
        backend_utilise=backend_utilise,
    )


@app.get("/api/admin/audit", tags=["admin"])
def admin_audit_crypto(
    limite: int = Query(50, ge=1, le=1000, description="Nombre max d'entrées d'audit"),
    _admin: dict[str, str] = Depends(_exiger_role_admin),
):
    """Retourne les ``limite`` dernières opérations ENCRYPT/DECRYPT/ROTATE/AUTO_MIGRATE/PURGE."""
    from securisys.token_audit import dernires_operations
    return {"total": limite, "operations": dernires_operations(limite)}


@app.post("/api/admin/purger-tokens", tags=["admin"], response_model=PurgeResult)
def admin_purger_tokens_inutilises(
    req: PurgeRequest,
    _admin: dict[str, str] = Depends(_exiger_role_admin),
):
    """
    Purge les tokens OAuth2 Gmail inutilisés depuis ``ttl_jours`` jours
    (défaut 90, configurable SECURISYS_TOKEN_PURGE_DAYS).

    Par sécurité, ``dry_run=True`` PAR DÉFAUT : passez ``dry_run=false``
    pour effectivement supprimer.
    """
    from securisys.token_audit import purger_tokens_inutilises
    from securisys.auth_gmail import TOKEN_PATH

    bilan = purger_tokens_inutilises(
        chemin_token_defaut=TOKEN_PATH,
        ttl_jours=req.ttl_jours,
        dry_run=req.dry_run,
    )
    supprimes = sum(1 for b in bilan if b.get("supprime"))
    erreurs = sum(1 for b in bilan if b.get("erreur"))
    return PurgeResult(
        ok=True,
        dry_run=req.dry_run,
        ttl_jours=req.ttl_jours,
        tokens_supprimes=supprimes,
        tokens_en_erreur=erreurs,
        details=bilan,
    )


@app.post("/api/admin/rotate-key", tags=["admin"], response_model=RotateKeyResult)
def admin_rotate_master_key(
    req: RotateKeyRequest,
    _admin: dict[str, str] = Depends(_exiger_role_admin),
):
    """
    Rotation AES master key (HORS DPAPI : DPAPI est lié à l'utilisateur Windows).

    Fonctionnement :
      1. Génère une NOUVELLE clé (si ``nouvelle_cle_b64url`` non fournie)
      2. Pour chaque token_path : déchiffre avec l'ancienne clé
         → re-chiffre avec la nouvelle clé (mode secure = 2 passes).
      3. Retourne LA NOUVELLE CLÉ (uniquement si générée auto).
         ⚠️ L'appelant DOIT la persister dans SECURISYS_MASTER_KEY avant
         redémarrage sinon les tokens deviennent illisibles !

    Pour DPAPI : rotation non applicable (lié à l'OS) ; endpoint retourne
    une réponse informative ``ok=true`` + message.
    """
    from securisys.auth_gmail import TOKEN_PATH
    from pathlib import Path
    import secrets
    from base64 import urlsafe_b64encode

    token_paths = req.token_paths or [TOKEN_PATH]
    backend_auto = None
    try:
        from securisys.auth_gmail import _choisir_backend_chiffrement
        backend_auto = _choisir_backend_chiffrement()
    except Exception:
        pass

    # Cas 1 : DPAPI → rotation gérée par l'OS, pas applicable.
    if backend_auto == "dpapi" and not req.forcer_meme_cle:
        return RotateKeyResult(
            ok=True,
            message=(
                "Backend actif = DPAPI (Windows). Aucune rotation nécessaire : "
                "DPAPI est lié à l'utilisateur+machine. Pour migrer de poste, "
                "appelez d'abord /api/admin/chiffrer-token avec backend=aes + "
                "SECURISYS_MASTER_KEY, puis rotate-key."
            ),
            tokens_traités=0,
            tokens_en_erreur=0,
            details=[],
            dry_run=req.dry_run,
        )

    # Cas 2 : AES. Si nouvelle clé absente → génération auto 32 octets.
    ancienne_cle = req.ancien_cle_b64url or os.environ.get("SECURISYS_MASTER_KEY", "")
    if not ancienne_cle:
        raise HTTPException(
            status_code=400,
            detail="Ancienne clé AES introuvable. Fournissez ancien_cle_b64url "
                   "OU définissez SECURISYS_MASTER_KEY pour pouvoir déchiffrer.",
        )

    nouvelle_cle = req.nouvelle_cle_b64url
    cle_juste_generee: str | None = None
    if not nouvelle_cle:
        # Génération sécurisée 32 octets aléatoires (HKDF-friendly)
        nouvelle_cle = urlsafe_b64encode(secrets.token_bytes(32)).decode("ascii")
        cle_juste_generee = nouvelle_cle

    if (
        not req.forcer_meme_cle
        and ancienne_cle.rstrip("=") == nouvelle_cle.rstrip("=")
    ):
        raise HTTPException(
            status_code=400,
            detail="Refus : nouvelle clé identique à l'ancienne. "
                   "Utilisez forcer_meme_cle=true si vous savez ce que vous faites.",
        )

    # Exécuter la rotation via token_utils (module centralisé)
    try:
        from securisys.token_utils import rotate_master_key
    except ImportError as exc:
        raise HTTPException(status_code=500, detail=f"token_utils indisponible: {exc}")

    details: list[dict[str, Any]] = []
    traites = 0
    erreurs = 0
    for chemin in token_paths:
        p = Path(chemin)
        entree: dict[str, Any] = {"chemin": str(p.resolve()), "ok": False, "erreur": None}
        if not p.exists():
            entree["erreur"] = "fichier inexistant"
            erreurs += 1
            details.append(entree)
            continue
        if req.dry_run:
            entree["ok"] = True
            entree["erreur"] = "dry_run — aucun fichier modifié"
            traites += 1
            details.append(entree)
            continue
        try:
            # Appel de rotate_master_key : un seul token à la fois (list[str] de 1)
            res = rotate_master_key(
                ancienne_cle=ancienne_cle,
                nouvelle_cle=nouvelle_cle,
                files=[str(p)],
            )
            # rotate_master_key renvoie dict[str, bool] {chemin: succès}
            succ = bool(res.get(str(p), False))
            entree["ok"] = succ
            if not succ:
                erreurs += 1
                entree["erreur"] = "rotation a échoué (valeur False du helper)"
            else:
                traites += 1
        except Exception as exc:
            erreurs += 1
            entree["erreur"] = f"{type(exc).__name__}: {exc}"
        details.append(entree)

    return RotateKeyResult(
        ok=erreurs == 0,
        message=(
            "Rotation réussie. ⚠️ Persistez LA NOUVELLE CLÉ dans "
            "SECURISYS_MASTER_KEY AVANT LE PROCHAIN REDÉMARRAGE."
            if cle_juste_generee
            else "Rotation terminée avec la clé fournie par l'appelant."
        ),
        tokens_traités=traites,
        tokens_en_erreur=erreurs,
        details=details,
        nouvelle_cle_generee=cle_juste_generee,
        dry_run=req.dry_run,
    )


# =====================================================================
#  Point d'entrée (uvicorn api.app:app)
# =====================================================================

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8443)
