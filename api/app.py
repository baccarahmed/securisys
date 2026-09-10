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
  GET  /api/sante          — vérification DB + TLS (health check)
  GET  /api/alertes        — ALERTE_ANOMALIE du journal security_events
  GET  /api/journal        — tous types du journal security_events
  GET  /api/comptes        — distribution type × gravité
  GET  /api/verdicts       — verdicts anti-phishing (CSV)
  GET  /api/rapport        — rapport de détection (CSV)
  POST /api/auth/verify    — vérification TOTP (D1 : garde admin)

DÉMARRAGE :
  uvicorn api.app:app --host 0.0.0.0 --port 8443 --reload
"""

from __future__ import annotations

import datetime as dt
import os
import sys
from typing import Any

from fastapi import FastAPI, Query, HTTPException
from fastapi.middleware.cors import CORSMiddleware
import pandas as pd
from pydantic import BaseModel

# -- Chemins du projet ---------------------------------------------------
RACINE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(RACINE, "database"))
sys.path.insert(0, os.path.join(RACINE, "auth"))

# -- Application FastAPI -------------------------------------------------
app = FastAPI(
    title="Securisys-Demo API",
    description="API REST de la plateforme de sécurisation d'entreprise (démo).",
    version="1.0.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["GET", "POST"],
    allow_headers=["*"],
)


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


# =====================================================================
#  Helpers internes
# =====================================================================

def _cfg():
    """Configuration DB via le module central (alertes_siem)."""
    from alertes_siem import configuration
    return configuration()


def _verifier_db() -> tuple[str, str]:
    """Teste la connexion DB avec TLS verify-full. Retourne (statut, tls)."""
    import psycopg2
    from alertes_siem import _connexion
    cfg = _cfg()
    try:
        conn = _connexion("app_observateur", "mdp_observateur_demo", cfg)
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
):
    """
    Dernières alertes ALERTE_ANOMALIE du journal security_events.
    Lecture via app_observateur (append-only, rôle de moindre privilège).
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
):
    """
    Journal complet de security_events (tous types).
    Permet de visualiser les événements système en plus des alertes SOC.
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
def integrite():
    """
    Vérifie l'intégrité de la chaîne de hachage immuable du journal
    (les ALERTE_ANOMALIE). Retourne un booléen + le détail.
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
def comptes():
    """
    Distribution type_evenement × gravité du journal security_events.
    Utile pour alimenter des tableaux de bord ou des graphiques temps réel.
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
):
    """
    Verdicts du filtre anti-phishing sur le corpus de courriels simulés.
    Source : email_security/data/verdicts.csv (généré par predict.py).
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
):
    """
    Rapport de détection d'anomalies (Isolation Forest + playbook SIEM).
    Source : ai_modules/anomaly_detection/data/anomalies_detectees.csv.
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
#  Auth — POST /api/auth/verify (D1 : garde TOTP)
# =====================================================================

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
#  Point d'entrée (uvicorn api.app:app)
# =====================================================================

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8443)
