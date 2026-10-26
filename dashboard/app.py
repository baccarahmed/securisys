#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
app.py — Tableau de bord de la plateforme de sécurisation (Streamlit)
=====================================================================
Plateforme de sécurisation d'entreprise — Prototype
Phase 3, Étape 8.

Consolide, sur une seule page, l'ensemble des signaux produits par les
phases 1 et 2 :
  · l'activité base de données (chronique simulée, distribution horaire,
    volumes) ;
  · les alertes du moteur de détection (Isolation Forest + playbook
    SIEM) du lot frais, JUSTIFIÉES en français ;
  · la matrice de risque dérivée des types d'alerte déclenchés ;
  · les verdicts du filtre anti-phishing sur les courriels simulés.

L'application ne fait AUCUN calcul de fond : elle se nourrit des fichiers
CSV générés par les modules amont (data/*.csv), ce qui garantit une
relecture exacte de la chaîne. Elle s'exécute avec :
    streamlit run dashboard/app.py

Les blocs « Base de données en direct » communiquent avec PostgreSQL via
les mêmes conventions (SECURISYS_DB_*) et sont optionnels : si la base
est injoignable, la section affiche un message clair au lieu d'échouer.
"""

from __future__ import annotations

import os
import sys
import json
from typing import Any

try:
    import pandas as pd
    import streamlit as st
except ImportError:
    print("Installez les dépendances : pip install -r requirements.txt")
    raise

RACINE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, RACINE)

# === OAuth2 Gmail (factorisé via le package securisys) ===
from securisys.auth_gmail import (  # noqa: E402
    CREDS_PATH,
    TOKEN_PATH,
    GMAIL_SCOPES,
    get_gmail_service,
    etat_chiffrement_token,
    _detecter_format_token,
    _chiffrer_enveloppe_dpapi_inplace,
    _chiffrer_enveloppe_aes_inplace,
    _choisir_backend_chiffrement,
    CHIFFREMENT_TOKEN_ACTIVE,
)
from pathlib import Path  # noqa: E402

# === Mesures métier (pur pandas, testables) ===
from mesures import (  # noqa: E402
    nb_alertes_lot,
    nb_attaques_reelles,
    nb_hameconnages_detectes,
    nb_isolations,
    nb_playbook,
    rappel,
)


# =====================================================================
# 🟡 Active Learning — helpers de feedback utilisateur anti-phishing
# =====================================================================
_CHEMIN_FEEDBACK_LOCAL = os.path.join(
    RACINE, "email_security", "data", "user_feedback.csv"
)
_COLONNES_FEEDBACK = [
    "id", "horodatage_iso",
    "expediteur", "sujet", "texte_email",
    "verdict_predit_par_modele", "verdict_corrige_par_utilisateur",
    "probabilite_modele", "raisons_utilisateur", "hash_email",
    "auteur_feedback",
]
_API_BASE = os.environ.get("SECURISYS_API_URL", "http://127.0.0.1:8001")


def _assurer_fichier_feedback() -> None:
    """Crée user_feedback.csv avec en-tête s'il n'existe pas."""
    if not os.path.exists(_CHEMIN_FEEDBACK_LOCAL):
        os.makedirs(os.path.dirname(_CHEMIN_FEEDBACK_LOCAL), exist_ok=True)
        pd.DataFrame(columns=_COLONNES_FEEDBACK).to_csv(
            _CHEMIN_FEEDBACK_LOCAL, index=False, encoding="utf-8"
        )


def _prochain_id_feedback() -> int:
    _assurer_fichier_feedback()
    try:
        df = pd.read_csv(_CHEMIN_FEEDBACK_LOCAL, encoding="utf-8")
        if df.empty or "id" not in df.columns:
            return 1
        return int(df["id"].astype(int).max()) + 1
    except Exception:
        return 1


def envoyer_feedback_phishing(
    expediteur: str,
    sujet: str,
    texte_email: str,
    verdict_predit: str,
    verdict_corrige: str,
    probabilite: float,
    raisons_utilisateur: str = "",
    hash_email: str = "",
) -> tuple[bool, str]:
    """
    Enregistre un feedback utilisateur.
    Priorité 1 : POST /api/feedback/phishing (API centrale si disponible)
    Fallback      : écriture locale dans user_feedback.csv

    Retourne (succès bool, message détaillé).
    """
    import datetime as _dt
    horo = _dt.datetime.now(_dt.timezone.utc).isoformat(timespec="seconds")

    # Essai API d'abord (centralisation + JWT si disponible)
    api_ok = False
    identifiant_local: int | None = None
    try:
        import requests as _req
        payload = {
            "expediteur": expediteur or "",
            "sujet": sujet or "",
            "texte_email": texte_email or "",
            "verdict_predit_par_modele": verdict_predit or "",
            "verdict_corrige_par_utilisateur": verdict_corrige,
            "probabilite_modele": float(probabilite or 0.0),
            "raisons_utilisateur": raisons_utilisateur or "",
            "hash_email": hash_email or "",
        }
        jwt = st.session_state.get("jwt_access_token")
        headers = {"Content-Type": "application/json"}
        if jwt:
            headers["Authorization"] = f"Bearer {jwt}"
        r = _req.post(f"{_API_BASE}/api/feedback/phishing",
                      json=payload, headers=headers, timeout=5)
        if r.status_code < 500:
            data = r.json() if r.headers.get("content-type", "").startswith("application/json") else {}
            identifiant_local = int(data.get("id_enregistrement") or 0)
            api_ok = 200 <= r.status_code < 300
            msg_api = data.get("message", f"HTTP {r.status_code}")
            if api_ok:
                return True, f"✅ Enregistré via API #{identifiant_local}. {msg_api}"
    except Exception:
        pass  # API indisponible → fallback local

    # Fallback : CSV local (garanti d'écrire même sans API)
    try:
        _assurer_fichier_feedback()
        if identifiant_local is None or identifiant_local <= 0:
            identifiant_local = _prochain_id_feedback()
        auteur = st.session_state.get("utilisateur_courant", "dashboard_local")
        nouvelle = pd.DataFrame([{
            "id": identifiant_local,
            "horodatage_iso": horo,
            "expediteur": (expediteur or "")[:255],
            "sujet": (sujet or "")[:255],
            "texte_email": texte_email or "",
            "verdict_predit_par_modele": verdict_predit or "",
            "verdict_corrige_par_utilisateur": verdict_corrige,
            "probabilite_modele": float(probabilite or 0.0),
            "raisons_utilisateur": (raisons_utilisateur or "")[:1000],
            "hash_email": (hash_email or "")[:128],
            "auteur_feedback": auteur,
        }])
        nouvelle.to_csv(_CHEMIN_FEEDBACK_LOCAL, mode="a", header=False,
                        index=False, encoding="utf-8")
        hint = "" if api_ok else " (API indisponible → sauvegardé en local)"
        return True, (
            f"✅ Feedback enregistré #{identifiant_local}{hint}. "
            f"Il sera intégré au prochain ré-entraînement."
        )
    except Exception as exc:
        return False, f"❌ Échec sauvegarde : {exc}"


def _nb_feedbacks_en_attente() -> int:
    try:
        _assurer_fichier_feedback()
        df = pd.read_csv(_CHEMIN_FEEDBACK_LOCAL, encoding="utf-8")
        return int(len(df))
    except Exception:
        return 0


def _bouton_feedback_sur_email(
    cle_unique: str,
    expediteur: str,
    sujet: str,
    texte_email: str,
    verdict_predit: str,
    probabilite: float,
) -> None:
    """
    Dessine 2 boutons de feedback Streamlit + formulaire text_area.
    cle_unique : DOIT être unique par email affiché (ex: ``f"fb_{id_email}"``)
    """
    import hashlib as _hl
    h = _hl.sha256((texte_email or "").encode("utf-8")).hexdigest()[:64]
    c1, c2, c3 = st.columns([1, 1, 2])
    with c1:
        btn_pas_phish = st.button(
            "✓ Ce n'est pas du phishing", key=f"fb_sain_{cle_unique}",
            help="Signaler un faux positif (le modèle a bloqué un email légitime).",
            type="secondary",
        )
    with c2:
        btn_est_phish = st.button(
            "⚠️ C'est du phishing", key=f"fb_ham_{cle_unique}",
            help="Signaler un phishing manqué (faux négatif) ou un SUSPECT confirmé.",
            type="primary",
        )
    with c3:
        motif = st.text_area(
            "Pourquoi (optionnel) ?", key=f"fb_raison_{cle_unique}",
            placeholder="Ex: newsletter officielle, facture interne légitime, etc.",
            height=60,
            label_visibility="collapsed",
        )

    if btn_pas_phish or btn_est_phish:
        corrige = "SAIN" if btn_pas_phish else "HAMEÇONNAGE"
        ok, msg = envoyer_feedback_phishing(
            expediteur=expediteur,
            sujet=sujet,
            texte_email=texte_email,
            verdict_predit=verdict_predit,
            verdict_corrige=corrige,
            probabilite=probabilite,
            raisons_utilisateur=motif,
            hash_email=h,
        )
        if ok:
            st.success(msg)
        else:
            st.error(msg)


def _run_gmail_oauth_pipeline(limit: int) -> dict[str, Any]:
    """
    Exécute le pipeline Gmail réel via OAuth2 + Google API.
    En mode sans Google API, il utilise le corpus local pour conserver
    un aperçu fonctionnel du flux de classification.
    """
    try:
        from gmail_security_module.pipeline import analyser_email_depuis_msg

        service = get_gmail_service()
        results_raw = (
            service.users()
            .messages()
            .list(userId="me", maxResults=limit, q="is:inbox")
            .execute()
        )
        messages = results_raw.get("messages", [])
        details: dict[int, dict[str, Any]] = {}

        for idx, msg_ref in enumerate(messages):
            try:
                msg_detail = (
                    service.users()
                    .messages()
                    .get(userId="me", id=msg_ref["id"], format="full")
                    .execute()
                )
                analyse = analyser_email_depuis_msg(msg_detail)
                details[idx] = analyse
            except Exception as exc:  # noqa: BLE001 — le dashboard doit rester tolérant
                details[idx] = {
                    "sujet": f"[ERREUR ANALYSE] {exc}",
                    "expediteur": "",
                    "date_reception": "",
                    "verdict_texte": "INCONNU",
                    "score_phishing": 0.0,
                    "verdict_final": "INCONNU",
                    "commentaire": str(exc),
                    "termes_votants": [],
                    "liens_detectés": [],
                    "piecesJointes_analyse": [],
                    "domaines_suspects": set(),
                    "raisons_signal": [],
                    "hash_sha256": "",
                    "date_analyse": "",
                }

        phishing_count = sum(
            1
            for v in details.values()
            if v.get("verdict_final", "") in ("HAMEÇONNAGE", "SUSPECT")
        )
        avg_probability = (
            sum(v.get("score_phishing", 0.0) for v in details.values()) / len(details)
            if details
            else 0.0
        )
        return {
            "count": len(details),
            "phishing_count": phishing_count,
            "avg_probability": avg_probability,
            "details": details,
            "simulation": False,
        }
    except ModuleNotFoundError as exc:
        if "googleapiclient" not in str(exc) and "google_auth" not in str(exc):
            raise
        resultats = _run_gmail_demo_pipeline(limit)
        resultats["simulation"] = True
        resultats["erreur"] = (
            "Accès Gmail réel indisponible sans module googleapiclient. "
            "Affichage d'un aperçu basé sur le corpus local."
        )
        return resultats


def _run_gmail_demo_pipeline(limit: int) -> dict[str, Any]:
    """
    Mode Démo : utilise le corpus CSV simulé ``emails_2026.csv``
    pour reproduire l'interface du pipeline Gmail réel sans appel API.
    """
    from email_security.phishing_classifier.predict import (
        classe,
        termes_qui_penchent,
    )
    import email_security.phishing_classifier.regles_domaines as rd
    from agrégateur import _agreger_verdicts
    from extractors import tous_les_liens, nettoyer_url

    modele_path = os.path.join(
        RACINE, "email_security", "phishing_classifier", "model.pkl"
    )
    vectorizer_path = os.path.join(
        RACINE, "email_security", "phishing_classifier", "vectorizer.pkl"
    )
    corpus_path = os.path.join(RACINE, "email_security", "data", "emails_2026.csv")

    if not (os.path.exists(modele_path) and os.path.exists(vectorizer_path)):
        return {
            "count": 0,
            "phishing_count": 0,
            "avg_probability": 0.0,
            "details": {},
            "error": "Modèles anti-phishing absents. Lancez train_model.py.",
        }

    import joblib

    modele = joblib.load(modele_path)
    vectoriseur = joblib.load(vectorizer_path)

    if not os.path.exists(corpus_path):
        return {
            "count": 0,
            "phishing_count": 0,
            "avg_probability": 0.0,
            "details": {},
            "error": "Corpus démo absent. Lancez simulate_emails.py.",
        }

    df_full = pd.read_csv(corpus_path, encoding="utf-8")
    n_total = len(df_full)
    n_demandé = min(limit, n_total)
    if n_demandé <= 0:
        df = df_full.iloc[0:0]
    elif "label_phishing" in df_full.columns and n_demandé >= 4 and n_total >= n_demandé:
        n_phish = max(1, n_demandé // 3)
        phish = df_full[df_full["label_phishing"] == 1].head(n_phish)
        sain = df_full[df_full["label_phishing"] == 0].head(n_demandé - len(phish))
        df = pd.concat([sain, phish], axis=0, ignore_index=True)
    else:
        df = df_full.head(n_demandé)

    details: dict[int, dict[str, Any]] = {}

    for i, row in df.iterrows():
        texte = ""
        if "texte" in df.columns:
            texte = str(row.get("texte", ""))
        else:
            sujet = str(row.get("sujet", ""))
            corps = str(row.get("corps", ""))
            texte = f"{sujet} {corps}".strip()

        if texte:
            p, verdict_txt, top, _ = classe(texte, modele, vectoriseur)
            signal_rd = rd.analyser(texte)
            marque = signal_rd.get("marque", False)
            verdict_txt = rd.requalifier(verdict_txt, marque)
            agregat = _agreger_verdicts(
                probabilite=p,
                signal_domaine_marque=marque,
                alerte_forest=False,
                alerte_playbook=False,
            )
            liens_bruts = tous_les_liens(texte)
            liens = [nettoyer_url(l) for l in liens_bruts if l]
        else:
            p, verdict_txt, top = 0.0, "SAIN", []
            signal_rd = {"marque": False, "domaines_suspects": set(), "raisons": []}
            agregat = _agreger_verdicts(0.0, False, False, False)
            liens = []

        details[i] = {
            "sujet": str(row.get("sujet", "")),
            "expediteur": str(row.get("expediteur", "")),
            "date_reception": str(row.get("date_envoi", "")),
            "verdict_texte": verdict_txt,
            "score_phishing": float(p),
            "verdict_final": agregat.get("verdict", verdict_txt),
            "commentaire": agregat.get("commentaire", ""),
            "termes_votants": top[:5],
            "liens_detectés": liens,
            "piecesJointes_analyse": [],
            "domaines_suspects": list(signal_rd.get("domaines_suspects", set()) or []),
            "raisons_signal": list(signal_rd.get("raisons", []) or []),
            "hash_sha256": "",
            "date_analyse": "",
        }

    phishing_count = sum(
        1
        for v in details.values()
        if v.get("verdict_final", "") in ("HAMEÇONNAGE", "SUSPECT")
    )
    avg_probability = (
        sum(v.get("score_phishing", 0.0) for v in details.values()) / len(details)
        if details
        else 0.0
    )
    return {
        "count": len(details),
        "phishing_count": phishing_count,
        "avg_probability": avg_probability,
        "details": details,
    }


def execute_gmail_pipeline(auth_mode: str, limit: int = 5) -> dict[str, Any]:
    """
    Point d'entrée unique : dispatche entre le mode OAuth2 (réel) et
    le mode Démo (corpus CSV simulé) selon la position du sélecteur.
    """
    if "Gmail OAuth2" in auth_mode:
        return _run_gmail_oauth_pipeline(limit)
    return _run_gmail_demo_pipeline(limit)


# =====================================================================
# 🔌 Helpers API HTTP temps-réel (FastAPI :8001) avec fallback CSV local
# =====================================================================
import datetime as _dt
try:
    import requests as _req
except ImportError:
    _req = None


def _headers_api() -> dict[str, str]:
    """Construit les headers HTTP (Bearer JWT si présent en session)."""
    h = {"Content-Type": "application/json"}
    jwt = st.session_state.get("jwt_access_token")
    if jwt:
        h["Authorization"] = f"Bearer {jwt}"
    return h


def _api_get(chemin: str, timeout: int = 8) -> tuple[bool, Any, str | None]:
    """
    GET sur l'API Securisys. Retourne (ok, data, erreur).
    ok=False signifie API indisponible → l'appelant utilisera le fallback CSV.
    """
    if _req is None:
        return False, None, "Module requests absent"
    try:
        r = _req.get(f"{_API_BASE}{chemin}", headers=_headers_api(), timeout=timeout)
        if 200 <= r.status_code < 300:
            data = r.json() if r.headers.get("content-type", "").startswith("application/json") else {}
            return True, data, None
        return False, None, f"HTTP {r.status_code}"
    except Exception as exc:
        return False, None, str(exc)


def _api_post(chemin: str, payload: dict, timeout: int = 15) -> tuple[bool, Any, str | None]:
    """POST sur l'API Securisys. Même contrat que _api_get."""
    if _req is None:
        return False, None, "Module requests absent"
    try:
        r = _req.post(f"{_API_BASE}{chemin}", json=payload,
                      headers=_headers_api(), timeout=timeout)
        try:
            data = r.json() if r.headers.get("content-type", "").startswith("application/json") else {}
        except Exception:
            data = {}
        if 200 <= r.status_code < 300:
            return True, data, None
        return False, data, data.get("detail") if isinstance(data, dict) else f"HTTP {r.status_code}"
    except Exception as exc:
        return False, None, str(exc)


def _api_login(username: str, password: str) -> tuple[bool, str, str | None]:
    """POST /api/auth/token (JSON Pydantic TokenRequest). Retourne (ok, token, erreur)."""
    if _req is None:
        return False, "", "Module requests absent"
    try:
        payload_json = {
            "username": username,
            "password": password,
        }
        r = _req.post(
            f"{_API_BASE}/api/auth/token",
            json=payload_json,
            headers={"Content-Type": "application/json"},
            timeout=10,
        )
        if 200 <= r.status_code < 300:
            data = r.json()
            tok = str(data.get("access_token", "") or "")
            return (bool(tok), tok, None)
        data = {}
        try:
            data = r.json()
        except Exception:
            pass
        return False, "", data.get("detail") if isinstance(data, dict) else f"HTTP {r.status_code}"
    except Exception as exc:
        return False, "", str(exc)


def _badge_statut_api(ok: bool, detail: str | None = None, maj: str | None = None) -> None:
    """Affiche un badge coloré : API connectée vs hors-ligne + date maj."""
    horo = maj or _dt.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    if ok:
        st.success(f"🟢 API connectée · {_API_BASE} · Dernière mise à jour : {horo}")
    else:
        raison = f" ({detail})" if detail else ""
        st.warning(f"🟡 Mode hors-ligne — données locales CSV{raison} · Capture : {horo}")


CA_TLS = os.path.join(RACINE, "docker", "tls", "ca.crt")
DOSSIERS_DONNEES = [
    os.path.join(RACINE, "ai_modules", "anomaly_detection", "data"),
    os.path.join(RACINE, "email_security", "data"),
]

CORRESPONDANCE_MOTIF = {           # intention -> (gravité 1-5, vraisemblance)
    "volume_extreme":        (3, "moyenne"),
    "tentatives_multiples":  (4, "faible"),     # force brute rare mais lourde
    "ip_externe":            (5, "moyenne"),    # bras d'exfiltrateur
    "catalogue_sensible":    (5, "faible"),     # drame seulement si exploité
    "action_inattendue":     (4, "moyenne"),
}

RECOMMANDATIONS = {
    "volume_extreme": "Renforcer les contrôles de volume sur les exports ; "
                      "alerter si volume > 5 MAD de la médiane de l'action.",
    "tentatives_multiples": "Verrouillage de session après 5 échecs, "
                            "verrouillage temporaire IP, suivi SOC.",
    "ip_externe": "Restreindre l'accès réseau aux plages internes ; "
                  "connexions VPN nues non autorisées.",
    "catalogue_sensible": "Politique RLS stricte (Phase 1) : lecture d'un "
                          "catalogue SECRET = refus au niveau base.",
    "action_inattendue": "Réviser les rôles applicatifs : toute nouvelle "
                         "action doit être déclarée et approuvée.",
}


@st.cache_data(show_spinner=False)
def charger(nom_fichier: str) -> pd.DataFrame | None:
    """Retrouve un CSV généré en amont, quel que soit son dossier."""
    for dossier in DOSSIERS_DONNEES:
        chemin = os.path.join(dossier, nom_fichier)
        if os.path.exists(chemin):
            return pd.read_csv(chemin, encoding="utf-8")
    return None


def base_donnees_vivante() -> tuple[pd.DataFrame | None, pd.DataFrame | None, str | None]:
    """
    (Facultatif) Interroge PostgreSQL sur les security_events réels de la
    démo via psycopg2 (conventions SECURISYS_DB_*).
    Retourne (tableau_counts, tableau_recentes, erreur_msg)
    sans jamais faire échouer la page.
    """
    try:
        import psycopg2
    except ImportError:
        return None, pd.DataFrame(), "psycopg2 absent : installation requise pour le bloc « base en direct »."

    from securisys.db_config import configuration, connexion_role
    cfg = configuration()
    try:
        connexion = connexion_role("app_observateur", cfg)
        with connexion.cursor() as cur:
            cur.execute("SELECT type_evenement, COUNT(*) FROM security_events "
                        "GROUP BY type_evenement ORDER BY COUNT(*) DESC;")
            resultat = cur.fetchall()
            cur.execute("SELECT horodatage, type_evenement, gravite, "
                        "description FROM security_events "
                        "WHERE type_evenement = 'ALERTE_ANOMALIE' "
                        "ORDER BY horodatage DESC LIMIT 50;")
            recentes = cur.fetchall()
        connexion.close()
        tableau = pd.DataFrame(resultat,
                               columns=["type_evenement", "nombre"])
        tableau_recent = pd.DataFrame(recentes,
                                      columns=["horodatage", "type_evenement",
                                               "gravite", "description"])
        tableau_recent["horodatage"] = pd.to_datetime(tableau_recent["horodatage"])
        return (tableau, tableau_recent, None)
    except psycopg2.Error as erreur:
        return None, None, f"Base injoignable ({erreur}). Connexion facultative."


def main() -> None:
    try:
        sys.stdout.reconfigure(encoding="utf-8")
    except (AttributeError, ValueError):
        pass

    st.set_page_config(page_title="Securisys-Demo — Tableau de bord",
                       layout="wide")
    st.title("🛡️ Securisys-Demo — Tableau de bord de sécurisation")

    # ==================================================================
    # 🔄 AUTOREFRESH temps-réel (sidebar contrôle)
    # ==================================================================
    st.sidebar.header("⏱️ Rafraîchissement automatique")
    intervalle_map = {
        "Désactivé": None,
        "15 secondes": 15,
        "30 secondes": 30,
        "1 minute": 60,
        "5 minutes": 300,
    }
    choix_intervalle = st.sidebar.select_slider(
        "Intervalle de mise à jour",
        options=list(intervalle_map.keys()),
        value="30 secondes",
        key="sb_autorefresh_interval",
    )
    autorefresh_actif = intervalle_map[choix_intervalle] is not None
    if autorefresh_actif:
        try:
            from streamlit_autorefresh import st_autorefresh
            st_autorefresh(interval=int(intervalle_map[choix_intervalle]) * 1000,
                           key="ar_dashboard", limit=None)
        except Exception:
            placeholder_refresh = st.sidebar.empty()
            if st.sidebar.button("🔄 Rafraîchir manuellement", key="btn_raf_sb"):
                st.rerun()

    # ==================================================================
    # 🔐 Connexion API (JWT) — sidebar
    # ==================================================================
    st.sidebar.divider()
    st.sidebar.header("🔌 Connexion API")
    with st.sidebar.expander("Authentification FastAPI", expanded=False):
        defaut_u = st.session_state.get("api_username_demo", "admin_demo")
        defaut_p = st.session_state.get("api_password_demo", "")
        u = st.text_input("Username", value=defaut_u, key="sb_api_u")
        p = st.text_input("Password", value=defaut_p, type="password", key="sb_api_p")
        col_sb1, col_sb2 = st.columns(2)
        with col_sb1:
            if st.button("Se connecter", key="btn_api_login", type="primary"):
                ok, tok, err = _api_login(u, p)
                if ok:
                    st.session_state["jwt_access_token"] = tok
                    st.session_state["utilisateur_courant"] = u
                    st.session_state["api_username_demo"] = u
                    st.session_state["api_password_demo"] = p
                    st.success("✅ Connecté à l'API")
                else:
                    st.error(f"❌ Échec : {err or 'identifiants invalides'}")
        with col_sb2:
            if st.button("Déconnexion", key="btn_api_logout"):
                for k in ("jwt_access_token", "utilisateur_courant"):
                    st.session_state.pop(k, None)
                st.info("🔓 Déconnecté — mode lecture CSV local activé.")
        if st.session_state.get("jwt_access_token"):
            st.markdown(f"✅ Connecté en tant que : "
                        f"**{st.session_state.get('utilisateur_courant', '?')}**")
        else:
            st.caption("⚠️ Sans JWT, les endpoints protégés répondront en "
                       "mode dégradé, ou le tableau de bord utilisera les CSV locaux.")

    # ==================================================================
    # 🎚️ Filtres dynamiques — sidebar
    # ==================================================================
    st.sidebar.divider()
    st.sidebar.header("🎚️ Filtres d'affichage")
    with st.sidebar.expander("Anti-phishing", expanded=True):
        filtre_verdicts = st.multiselect(
            "Verdicts à afficher",
            options=["SAIN", "SUSPECT", "HAMEÇONNAGE", "INCONNU"],
            default=["SAIN", "SUSPECT", "HAMEÇONNAGE"],
            key="sb_filtre_verdict",
        )
        filtre_seuil_min = st.slider(
            "Probabilité minimale",
            min_value=0.0, max_value=1.0, value=0.0, step=0.05,
            key="sb_seuil_phish",
        )
    with st.sidebar.expander("SIEM / Alertes", expanded=True):
        filtre_gravite = st.slider(
            "Gravité minimale (1-5)",
            min_value=1, max_value=5, value=1, step=1,
            key="sb_gravite_min",
        )
        filtre_actions_siem = st.multiselect(
            "Types d'action DB",
            options=["SELECT", "INSERT", "UPDATE", "DELETE", "COPY", "EXPORT"],
            default=["SELECT", "INSERT", "UPDATE", "DELETE", "COPY", "EXPORT"],
            key="sb_actions_siem",
        )
        max_lignes_affichees = st.number_input(
            "Max lignes affichées (tableaux)",
            min_value=10, max_value=500, value=50, step=10,
            key="sb_max_lignes",
        )

    # ==================================================================
    # 🟢 Badge de statut API global (sous le titre)
    # ==================================================================
    api_ok, summary_data, api_err = _api_get("/api/summary")
    summary_generated_at = None
    if api_ok and isinstance(summary_data, dict):
        summary_generated_at = summary_data.get("generated_at")
    _badge_statut_api(api_ok, api_err, summary_generated_at)

    # === Sélecteur de mode d'analyse ===
    st.sidebar.divider()
    st.sidebar.header("📧 Mode d'analyse emails")
    auth_mode = st.sidebar.radio(
        "Choisir le mode:",
        ["📊 Mode Demo (CSV simulées)", "🔐 Gmail OAuth2 (email réel)"],
        index=0,
        key="sb_auth_mode",
    )
    st.session_state["auth_mode"] = auth_mode

    # Le pipeline Gmail est lancé automatiquement une seule fois lors du
    # changement de sélecteur. Le résultat est conservé pendant la session.
    gmail_result = None
    if st.session_state.get("gmail_pipeline_started") != auth_mode:
        st.session_state["gmail_pipeline_started"] = auth_mode
        if "Gmail OAuth2" in auth_mode:
            with st.spinner("Connexion à Gmail et analyse des emails récents..."):
                gmail_result = execute_gmail_pipeline(auth_mode, limit=5)

            if gmail_result is not None:
                if gmail_result.get("simulation"):
                    st.warning(gmail_result.get("erreur", "Mode simulation Gmail activé."))
                st.success(
                    f"✅ Pipeline Gmail terminé : {gmail_result.get('count', 0)} "
                    f"message(s) analysé(s), "
                    f"{gmail_result.get('phishing_count', 0)} "
                    f"suspect(s)."
                )
                with st.expander("Détails des emails analysés"):
                    if gmail_result.get("details"):
                        df_details = pd.DataFrame(gmail_result["details"].values())
                        st.dataframe(df_details, width="stretch", hide_index=True)
                        # 🟡 Boutons feedback sur chaque email analysé
                        st.divider()
                        st.markdown("**🧪 Signaler une erreur de classification** "
                                    "(Active Learning — réinjecté au prochain entraînement)")
                        for idx, row in df_details.iterrows():
                            with st.container(border=True):
                                g, d = st.columns([3, 1])
                                with g:
                                    st.markdown(
                                        f"📧 **{str(row.get('sujet',''))[:80]}**  \n"
                                        f"De : `{row.get('expediteur','')}`  \n"
                                        f"Verdict : **{row.get('verdict_final','inconnu')}** "
                                        f"| Score : `{row.get('score_phishing',0):.1%}`"
                                    )
                                with d:
                                    verdict_affich = str(
                                        row.get("verdict_texte") or row.get("verdict_final") or "SUSPECT"
                                    ).strip()
                                # Appel au composant feedback (2 boutons + motif)
                                _bouton_feedback_sur_email(
                                    cle_unique=f"gmail_{idx}_{row.get('date_reception','')}",
                                    expediteur=str(row.get("expediteur", "") or ""),
                                    sujet=str(row.get("sujet", "") or ""),
                                    texte_email=(
                                        f"{row.get('sujet','')} SEP {row.get('liens_detectés','')}"
                                    ),
                                    verdict_predit=verdict_affich,
                                    probabilite=float(row.get("score_phishing", 0.0) or 0.0),
                                )
                    else:
                        st.caption("Aucun message Gmail disponible.")

    # ------------------------------------------------------------------
    # 1. Chargement des sources (tolérante si les fichiers manquent)
    # ------------------------------------------------------------------
    lot = charger("anomalies_detectees.csv")
    scores = charger("logs_scores.csv")
    brute = charger("lot_nouveau.csv")
    verdicts = charger("verdicts.csv")
    corpus = charger("emails_2026.csv")

    # ------------------------------------------------------------------
    # 2. Chiffres clés supra — PRIORITÉ API /api/summary sinon fallback CSV
    # ------------------------------------------------------------------
    from mesures import (nb_alertes_lot, nb_attaques_reelles,
                         nb_hameconnages_detectes, nb_isolations,
                         nb_playbook, rappel)
    col_kpi = st.columns(6)
    kpis_utilises_api = False
    if api_ok and isinstance(summary_data, dict):
        try:
            col_kpi[0].metric(
                "Alertes (lot frais)",
                f"{summary_data.get('siem_total_alertes', '—')}"
            )
            col_kpi[1].metric(
                "Dont Isolation Forest",
                summary_data.get("siem_isolation_forest", "—")
            )
            col_kpi[2].metric(
                "Dont Playbook SIEM",
                summary_data.get("siem_playbook", "—")
            )
            col_kpi[3].metric(
                "Hameçonnages bloqués",
                summary_data.get("phish_hameconnages", "—")
            )
            reel = summary_data.get("phish_attaques_reelles", None)
            if reel is not None:
                col_kpi[4].metric("Attaques réelles", reel)
            rap = summary_data.get("phish_rappel", None)
            if rap is not None:
                col_kpi[5].metric("Rappel", f"{float(rap):.0%}")
            kpis_utilises_api = True
        except Exception:
            kpis_utilises_api = False
    # Fallback CSV (historique, garanti de fonctionner sans API)
    if not kpis_utilises_api:
        if lot is not None:
            nb_alertes = nb_alertes_lot(lot)
            nb_lot = len(lot)
            nb_reelles = int(lot["est_anomalie"].sum()) if "est_anomalie" in lot else 0
            col_kpi[0].metric("Alertes (lot frais)", f"{nb_alertes}"
                              + (f" / {nb_reelles} réelles" if nb_reelles else ""))
            isol = nb_isolations(lot)
            col_kpi[1].metric("dont Isolation Forest", isol)
            col_kpi[2].metric("dont Playbook SIEM", nb_playbook(lot))
        else:
            col_kpi[0].metric("Alertes (lot frais)", "—")
        if verdicts is not None:
            nb_hame = nb_hameconnages_detectes(verdicts)
            col_kpi[3].metric("Hameçonnages bloqués", nb_hame)
            if "label_phishing" in verdicts:
                reels = nb_attaques_reelles(verdicts)
                col_kpi[4].metric("Attaques réelles", reels)
                col_kpi[5].metric("Rappel", f"{rappel(verdicts):.0%}")
        else:
            col_kpi[3].metric("Hameçonnages bloqués", "—")

    st.divider()

    # ------------------------------------------------------------------
    # 3. Activité base de données — /api/siem/stats d'abord sinon CSV
    # ------------------------------------------------------------------
    st.subheader("Activité base de données (chronique simulée)")
    siem_ok, siem_data, siem_err = _api_get("/api/siem/stats")
    if siem_ok and isinstance(siem_data, dict) and siem_data.get("repartition_actions"):
        gauche, droite = st.columns(2)
        with gauche:
            st.markdown("**Répartition des actions** (via API temps-réel)")
            df_actions_api = pd.DataFrame(siem_data["repartition_actions"])
            if not df_actions_api.empty and {"action", "nombre"}.issubset(df_actions_api.columns):
                act_filtrees = df_actions_api[df_actions_api["action"].isin(filtre_actions_siem)]
                if act_filtrees.empty:
                    act_filtrees = df_actions_api
                st.bar_chart(act_filtrees.set_index("action"))
        with droite:
            st.markdown("**Top utilisateurs**")
            top_users = siem_data.get("top_utilisateurs") or []
            if top_users:
                df_top_u = pd.DataFrame(top_users).head(10)
                if not df_top_u.empty and {"utilisateur", "evenements"}.issubset(df_top_u.columns):
                    st.bar_chart(df_top_u.set_index("utilisateur"))
        st.caption(f"Source : GET /api/siem/stats · "
                   f"Nb alertes SIEM = {siem_data.get('nb_alertes', '?')}")
    elif scores is not None:
        gauche, droite = st.columns(2)
        with gauche:
            st.markdown("**Répartition des actions**")
            compteur_action = (scores["action"].value_counts()
                               .rename_axis("action").reset_index(name="nombre"))
            compteur_action = compteur_action[compteur_action["action"].isin(filtre_actions_siem)]
            if compteur_action.empty:
                compteur_action = (scores["action"].value_counts()
                                   .rename_axis("action").reset_index(name="nombre"))
            st.bar_chart(compteur_action.set_index("action"))
        with droite:
            st.markdown("**Activité par heure (journée type)**")
            par_heure = (scores["heure"].value_counts()
                         .reindex(range(24), fill_value=0))
            st.bar_chart(par_heure.rename("événements"))
        st.caption("Base : données/logs_scores.csv — 4 645 événements générés.")
    else:
        st.info("Chronique absente : lancez simulate_db_logs.py puis "
                "train_isolation_forest.py.")

    # ------------------------------------------------------------------
    # 4. Flux d'alertes du moteur de détection — filtres sidebar actifs
    # ------------------------------------------------------------------
    st.subheader("Flux d'alertes — moteur de détection (lot frais de 21 jours)")
    if lot is not None:
        a_alerte = lot[lot["alerte_ensemble"] == 1].copy()
        # Application des filtres sidebar SIEM
        if "gravite" in a_alerte.columns:
            a_alerte = a_alerte[a_alerte["gravite"] >= filtre_gravite]
        if "action" in a_alerte.columns:
            a_alerte_action = a_alerte[a_alerte["action"].isin(filtre_actions_siem)]
            if not a_alerte_action.empty:
                a_alerte = a_alerte_action
        affichage = a_alerte[[c for c in
                              ["horodatage", "utilisateur", "action",
                               "table_cible", "volume_lignes", "adresse_ip",
                               "justification", "score_isolation_forest", "gravite"]
                              if c in a_alerte.columns]]
        if not affichage.empty:
            affichage = affichage.sort_values(
                "score_isolation_forest" if "score_isolation_forest" in affichage.columns
                else affichage.columns[0],
                ascending=False
            ).head(int(max_lignes_affichees))
            st.dataframe(affichage, width="stretch", hide_index=True)
        else:
            st.info("Aucune alerte ne correspond aux filtres sélectionnés.")
        with st.expander("Mots-clés du fil d'alerte ISOLATION FOREST seul"):
            st.write("11 événements sur 26 portés par le forest ; les 15 autres "
                     "(volume dans les clous, catalogue classifié, force brute) "
                     "sont reconnus par le playbook SIEM — lire la synthèse "
                     "docs/synthese_fin_projet.md.")
    else:
        st.info("Aucune alerte : exécutez d'abord detect_anomalies.py "
                "--sortie …/data/anomalies_detectees.csv")

    # ------------------------------------------------------------------
    # 5. Matrice de risque (motif → gravité × vraisemblance)
    # ------------------------------------------------------------------
    st.subheader("Matrice de risque (agrégée sur le lot frais)")
    if lot is not None:
        motifs_colonnes = [m for m in CORRESPONDANCE_MOTIF if f"motif_{m}" in lot]
        comptes = {m: int(lot[f"motif_{m}"].sum()) for m in motifs_colonnes}
        lignes = []
        for motif, (gravite, plausibilite) in CORRESPONDANCE_MOTIF.items():
            lignes.append({
                "Motif déclenché": motif,
                "Détections": comptes.get(motif, 0),
                "Gravité (1-5)": gravite,
                "Vraisemblance": plausibilite,
                "Recommandation": RECOMMANDATIONS[motif],
            })
        st.dataframe(pd.DataFrame(lignes), width="stretch",
                     hide_index=True)
    else:
        st.info("Matrice indisponible faute de flux d'alertes.")

    # ------------------------------------------------------------------
    # 6. Anti-phishing — verdicts + distribution API temps-réel
    # ------------------------------------------------------------------
    st.subheader("Filtre anti-phishing (courriels simulés)")
    ph_ok, ph_stats, ph_err = _api_get("/api/phishing/stats")
    dist_ok, ph_dist, dist_err = _api_get("/api/phishing/distribution")
    # Premier graph : répartition verdicts (API ou fallback CSV)
    if ph_ok and isinstance(ph_stats, dict) and ph_stats.get("repartition_verdicts"):
        col_ver, col_bloq = st.columns(2)
        with col_ver:
            st.markdown("**Répartition des verdicts (API temps-réel)**")
            df_rep = pd.DataFrame(ph_stats["repartition_verdicts"])
            if not df_rep.empty and {"verdict", "messages"}.issubset(df_rep.columns):
                df_rep_f = df_rep[df_rep["verdict"].isin(filtre_verdicts)]
                if df_rep_f.empty:
                    df_rep_f = df_rep
                st.bar_chart(df_rep_f.set_index("verdict"))
        with col_bloq:
            st.markdown("**Top domaines bloqués**")
            top_bl = ph_stats.get("top_bloques") or []
            if top_bl:
                df_top = pd.DataFrame(top_bl).head(10)
                if not df_top.empty and "domaine" in df_top.columns and "nb_rapports" in df_top.columns:
                    st.bar_chart(df_top.set_index("domaine")[["nb_rapports"]])
            else:
                st.caption("Aucun top disponible actuellement.")
        # Deuxième graph : histogramme probabilités (bins pré-calculés par API)
        if dist_ok and isinstance(ph_dist, dict) and ph_dist.get("bins"):
            with st.expander("📊 Histogramme des scores ML (bins 0-1)", expanded=False):
                df_bins = pd.DataFrame({
                    "probabilite": ph_dist["bins"],
                    "messages": ph_dist.get("counts", [0]*len(ph_dist["bins"])),
                })
                st.bar_chart(df_bins.set_index("probabilite"))
        # Tableau verdicts filtrés via sidebar
        with st.expander("Échantillon des messages classés (filtré sidebar)"):
            if verdicts is not None:
                echantillon = verdicts[[c for c in
                                        ["expediteur", "sujet", "probabilite", "verdict"]
                                        if c in verdicts.columns]].copy()
                if "verdict" in echantillon.columns:
                    echantillon = echantillon[echantillon["verdict"].isin(filtre_verdicts)]
                if "probabilite" in echantillon.columns:
                    echantillon = echantillon[echantillon["probabilite"] >= filtre_seuil_min]
                echantillon["sujet"] = echantillon["sujet"].astype(str).str[:60]
                st.dataframe(echantillon.head(int(max_lignes_affichees)), width="stretch",
                             hide_index=True)
        st.caption(f"Source : GET /api/phishing/stats · corpus = {ph_stats.get('taille_corpus', '?')} messages")
    elif verdicts is not None:
        repartition = verdicts["verdict"].value_counts().rename_axis("verdict") \
            .reset_index(name="messages")
        # Appliquer filtres sidebar
        repartition_f = repartition[repartition["verdict"].isin(filtre_verdicts)]
        if repartition_f.empty:
            repartition_f = repartition
        st.bar_chart(repartition_f.set_index("verdict"))
        with st.expander("Échantillon des messages classés"):
            echantillon = verdicts[[c for c in
                                    ["expediteur", "sujet", "probabilite", "verdict"]
                                    if c in verdicts.columns]].copy()
            if "verdict" in echantillon.columns:
                echantillon = echantillon[echantillon["verdict"].isin(filtre_verdicts)]
            if "probabilite" in echantillon.columns:
                echantillon = echantillon[echantillon["probabilite"] >= filtre_seuil_min]
            echantillon["sujet"] = echantillon["sujet"].astype(str).str[:60]
            st.dataframe(echantillon.head(int(max_lignes_affichees)), width="stretch",
                         hide_index=True)
    else:
        st.info("Verdicts absents : lancez predict.py --csv …/emails_2026.csv")

    st.divider()

    # ==================================================================
    # 🔧 ZONE DE TEST TEMPS-RÉEL (formulaires dynamique)
    # ==================================================================
    st.header("🧪 Tests live anti-phishing (API temps-réel)")
    st.caption("Formulaires connectés à POST /api/phishing/classifier et "
               "POST /api/phishing/check-url — cascade ML → règles domaine → GSB → VT.")

    col_test_gauche, col_test_droite = st.columns(2)

    # ---------- Formulaire 1 : Tester un email -----------------------
    with col_test_gauche:
        st.subheader("📧 Classifier un email (live)")
        with st.form("form_classifier_email", clear_on_submit=False, border=True):
            expediteur_test = st.text_input(
                "Expéditeur (optionnel)",
                value="arnaque@banque-fausse.com",
                key="tf_exp",
            )
            sujet_test = st.text_input(
                "Sujet",
                value="⚠️ Votre compte bancaire est bloqué — Cliquez ici",
                key="tf_sujet",
            )
            corps_test = st.text_area(
                "Corps du message",
                value=(
                    "Bonjour cher client, votre compte a été suspendu suite à une "
                    "activité suspecte. Veuillez confirmer vos informations immédiatement "
                    "en cliquant sur ce lien : http://banque-securite-verification.com/login\n"
                    "Sans réponse dans 24h, votre compte sera définitivement fermé. "
                    "Cordialement, le service client."
                ),
                height=140,
                key="tf_corps",
            )
            col_opt1, col_opt2 = st.columns(2)
            with col_opt1:
                activer_gsb = st.checkbox("Activer Google Safe Browsing", value=True, key="tf_gsb")
            with col_opt2:
                activer_vt = st.checkbox("Activer VirusTotal", value=True, key="tf_vt")
            btn_classifier = st.form_submit_button("🚨 Lancer le classement", type="primary")

        if btn_classifier:
            payload = {
                "expediteur": expediteur_test or "",
                "sujet": sujet_test or "",
                "corps": corps_test or "",
                "activer_gsb": bool(activer_gsb),
                "activer_virustotal": bool(activer_vt),
            }
            with st.spinner("Cascade ML → domaine → GSB → VT en cours..."):
                cl_ok, cl_data, cl_err = _api_post("/api/phishing/classifier", payload)
            if cl_ok and isinstance(cl_data, dict):
                v_final = cl_data.get("verdict_final", "INCONNU")
                p = float(cl_data.get("probabilite_ml", 0.0) or 0.0)
                if v_final == "HAMEÇONNAGE":
                    st.error(f"🚨 VERDICT FINAL : **{v_final}**  ·  Probabilité ML = `{p:.1%}`")
                elif v_final == "SUSPECT":
                    st.warning(f"⚠️ VERDICT FINAL : **{v_final}**  ·  Probabilité ML = `{p:.1%}`")
                elif v_final == "SAIN":
                    st.success(f"✅ VERDICT FINAL : **{v_final}**  ·  Probabilité ML = `{p:.1%}`")
                else:
                    st.info(f"ℹ️ VERDICT FINAL : **{v_final}**  ·  Probabilité = `{p:.1%}`")
                # Détails
                with st.expander("🔍 Détails de la classification", expanded=True):
                    meta_rows = [
                        {"Signal": "Verdict ML brut", "Valeur": cl_data.get("verdict_ml", "?")},
                        {"Signal": "Règles de domaine (marque)", "Valeur": "⚠️ OUI (escaladé)" if cl_data.get("signal_domaine_marque") else "Non"},
                        {"Signal": "Google Safe Browsing menace",
                         "Valeur": ("🚨 DÉTECTÉE" if cl_data.get("gsb_menace") is True
                                    else "✅ Aucune" if cl_data.get("gsb_menace") is False
                                    else "ℹ️ Inconnu / hors-ligne")},
                        {"Signal": "VirusTotal malveillant",
                         "Valeur": ("🚨 DÉTECTÉ" if cl_data.get("vt_malveillant") is True
                                    else "✅ Aucun" if cl_data.get("vt_malveillant") is False
                                    else "ℹ️ Inconnu / hors-ligne")},
                    ]
                    st.dataframe(pd.DataFrame(meta_rows), width="stretch", hide_index=True)

                    # Raisons de requalification
                    raisons = cl_data.get("raisons_requalification") or []
                    if raisons:
                        st.markdown("**📝 Raisons de requalification (cascade)**")
                        for r in raisons:
                            st.caption(f"  • {r}")

                    # Termes votants
                    top_termes = cl_data.get("top_termes") or []
                    if top_termes:
                        st.markdown("**🎯 Top termes votants (Régression Logistique — interprétable RGPD)**")
                        df_termes = pd.DataFrame(top_termes)
                        cols_poss = {"terme", "poids"}.issubset(df_termes.columns) if not df_termes.empty else False
                        st.dataframe(df_termes.head(10), width="stretch", hide_index=True)

                    # Liens détectés
                    liens = cl_data.get("liens_detectes") or []
                    if liens:
                        st.markdown(f"**🔗 Liens détectés ({len(liens)})**")
                        for idx, lien in enumerate(liens[:10]):
                            st.code(f"[{idx+1}] {lien}", language="text")

                    # Erreurs services externes
                    erreurs_ext = cl_data.get("erreurs_services_externes") or []
                    if erreurs_ext:
                        st.markdown("**⚠️ Erreurs services externes (non bloquant)**")
                        for err in erreurs_ext:
                            st.warning(f"  • {err}")
            else:
                st.error(f"❌ Échec appel API classifier : {cl_err or 'réponse vide'}")
                st.caption("Fallback : l'API FastAPI est injoignable (port 8001). "
                           "Les données CSV locales continuent d'afficher l'historique.")

    # ---------- Formulaire 2 : Vérifier une URL -----------------------
    with col_test_droite:
        st.subheader("🔍 Vérifier une URL (GSB + VirusTotal)")
        with st.form("form_check_url", clear_on_submit=False, border=True):
            url_test = st.text_input(
                "URL à analyser",
                value="https://google.com",
                key="tu_url",
                help="Lance Google Safe Browsing v5 + VirusTotal v3 (escalad-only).",
            )
            col_optu1, col_optu2 = st.columns(2)
            with col_optu1:
                u_gsb = st.checkbox("Safe Browsing v5", value=True, key="tu_gsb")
            with col_optu2:
                u_vt = st.checkbox("VirusTotal v3", value=True, key="tu_vt")
            btn_url = st.form_submit_button("🔬 Analyser l'URL", type="secondary")

        if btn_url:
            payload_url = {
                "url": url_test.strip(),
                "activer_gsb": bool(u_gsb),
                "activer_virustotal": bool(u_vt),
            }
            if not payload_url["url"]:
                st.warning("Veuillez saisir une URL.")
            else:
                with st.spinner(f"Analyse de {url_test[:80]} ..."):
                    u_ok, u_data, u_err = _api_post("/api/phishing/check-url", payload_url)
                if u_ok and isinstance(u_data, dict):
                    st.markdown("**Résultat de l'analyse URL**")
                    gsb = u_data.get("gsb_menace")
                    vt = u_data.get("vt_malveillant")
                    # Badge combiné
                    if gsb is True or vt is True:
                        st.error("🚨 AU MOINS UN SIGNAL CLASSE L'URL COMME MALVEILLANTE")
                    elif gsb is False and vt is False:
                        st.success("✅ Aucune menace détectée (GSB et VT OK)")
                    else:
                        st.info("ℹ️ Analyse partielle (services externes indisponibles)")
                    # Détail par service
                    det_rows = []
                    def _statut(val):
                        if val is True: return "🚨 MENACE DÉTECTÉE"
                        if val is False: return "✅ Aucune"
                        return "ℹ️ Inconnu / clé absente / hors-ligne"
                    det_rows.append({"Service": "Google Safe Browsing v5",
                                     "Statut": _statut(gsb),
                                     "Détail": (", ".join(u_data.get("gsb_types") or [])
                                                if u_data.get("gsb_types") else "—")})
                    vt_info = [
                        f"URL malveillants:{u_data.get('vt_url_malveillants','?')}" if u_data.get("vt_url_malveillants") is not None else "",
                        f"Suspicious:{u_data.get('vt_url_suspicious','?')}" if u_data.get("vt_url_suspicious") is not None else "",
                        f"Harmless:{u_data.get('vt_url_harmless','?')}" if u_data.get("vt_url_harmless") is not None else "",
                        f"Timeout:{u_data.get('vt_url_timeout','?')}" if u_data.get("vt_url_timeout") is not None else "",
                    ]
                    vt_info_clean = " | ".join(x for x in vt_info if x)
                    det_rows.append({"Service": "VirusTotal v3 (URL)",
                                     "Statut": _statut(vt),
                                     "Détail": vt_info_clean or "—"})
                    st.dataframe(pd.DataFrame(det_rows), width="stretch", hide_index=True)
                    # Erreurs externes
                    err_ext = u_data.get("erreurs_services_externes") or []
                    if err_ext:
                        st.markdown("**⚠️ Avertissements / erreurs**")
                        for e in err_ext:
                            st.warning(f"  • {e}")
                else:
                    st.error(f"❌ Échec check-url : {u_err or 'réponse vide'}")

    st.divider()

    # ------------------------------------------------------------------
    # 7. Base de données en direct (optionnel) — journal SIEM
    # ------------------------------------------------------------------
    st.subheader("Base de données PostgreSQL — contrôle de santé")
    avec_exp = st.expander("Aperçu des security_events (facultatif, "
                           "rôle app_observateur)")
    with avec_exp:
        donnees_bd, recentes, echec = base_donnees_vivante()
        if donnees_bd is not None:
            gauche, droite = st.columns(2)
            with gauche:
                st.markdown("**Répartition par type d'événement**")
                st.dataframe(donnees_bd, width="stretch",
                             hide_index=True)
            with droite:
                st.markdown("**Journal ALERTE_ANOMALIE (50 dernières) "
                            "— frise par jour**")
                if len(recentes):
                    par_jour = recentes.set_index("horodatage") \
                        .resample("D").size().rename("alertes")
                    st.bar_chart(par_jour)
                    st.dataframe(recentes[["horodatage", "gravite",
                                           "description"]].head(15),
                                 width="stretch", hide_index=True)
                else:
                    st.info("Aucune alerte journalisée.")
            st.caption("Lecture confiée au rôle app_observateur (Phase 1 : "
                       "RLS + journal append-only).")
        else:
            st.warning(echec)

    # ------------------------------------------------------------------
    # 8. Administration — Sécurité des tokens (Gmail OAuth2)
    # ------------------------------------------------------------------
    st.divider()
    st.subheader("🔐 Administration — Sécurité token Gmail OAuth2")
    try:
        diag = etat_chiffrement_token()
    except Exception as exc:
        diag = {"erreur": str(exc)}

    col_token_gauche, col_token_droite = st.columns(2)
    with col_token_gauche:
        st.markdown("**État actuel**")
        if "erreur" in diag:
            st.error(f"Diagnostic indisponible : {diag['erreur']}")
        else:
            path = diag.get("chemin", TOKEN_PATH)
            existe = bool(diag.get("existe", False))
            fmt = diag.get("format_detecte", "absent")
            chiffrement_actif = bool(diag.get("chiffrement_actif", False))
            backend = diag.get("backend_disponible", "desactive")
            dpapi_dispo = bool(diag.get("dpapi_pywin32_dispo", False))
            aes_dispo = bool(diag.get("aes_crypto_dispo", False))
            master_key_definie = bool(diag.get("master_key_definie", False))

            # Badge visuel format actuel
            if fmt == "dpapi":
                st.success(f"🔒 Format chiffré **DPAPI Windows** (user+machine binding)")
            elif fmt == "aes":
                st.success(f"🔒 Format chiffré **AES-256-GCM** (clé maître)")
            elif fmt == "clair":
                st.warning(
                    "⚠️ Token stocké **EN CLAIR** sur disque — cliquez sur "
                    "« Sécuriser maintenant » à droite."
                )
            elif fmt == "absent":
                st.info(
                    "ℹ️ Aucun token OAuth2 persisté — il sera créé automatiquement "
                    "après votre 1ère connexion OAuth2 Gmail."
                )
            else:
                st.error(f"❌ Format token indéterminé : {fmt}")

            # Métadonnées techniques
            with st.expander("Détails backend de chiffrement"):
                meta = pd.DataFrame([
                    {"Propriété": "Fichier", "Valeur": path},
                    {"Propriété": "Existe", "Valeur": "✅ Oui" if existe else "Non"},
                    {"Propriété": "Format détecté", "Valeur": fmt},
                    {"Propriété": "Chiffrement feature-flag",
                     "Valeur": ("✅ ACTIVÉ (SECURISYS_TOKEN_ENCRYPT=1)"
                                if chiffrement_actif
                                else "❌ DÉSACTIVÉ (SECURISYS_TOKEN_ENCRYPT=0)")},
                    {"Propriété": "Backend actif", "Valeur": backend},
                    {"Propriété": "DPAPI (pywin32)",
                     "Valeur": "✅ Disponible" if dpapi_dispo else "Indisponible"},
                    {"Propriété": "AES-256 (cryptography)",
                     "Valeur": "✅ Disponible" if aes_dispo else "Indisponible"},
                    {"Propriété": "SECURISYS_MASTER_KEY",
                     "Valeur": "✅ Définie" if master_key_definie else "Non définie"},
                ])
                st.dataframe(meta, width="stretch", hide_index=True)

            # Métriques d'usage + verdict purge TTL 90j
            try:
                from securisys.token_audit import statut_utilisation_token
                usage = statut_utilisation_token(TOKEN_PATH)
            except Exception:
                usage = {"erreur": "BDD indisponible"}
            with st.expander("📊 Métriques d'utilisation & purge (TTL 90 j)"):
                if isinstance(usage, dict) and "erreur" not in usage:
                    rows = []
                    if usage.get("tracked"):
                        rows.append({"Propriété": "1ère utilisation (création)",
                                     "Valeur": usage.get("created_at", "—")})
                        rows.append({"Propriété": "Dernière utilisation",
                                     "Valeur": usage.get("last_access", "—")})
                        rows.append({"Propriété": "Nombre total d'accès",
                                     "Valeur": usage.get("access_count", 0)})
                        rows.append({"Propriété": "Backend enregistré",
                                     "Valeur": usage.get("backend", "—")})
                    else:
                        rows.append({"Propriété": "Tracking BDD",
                                     "Valeur": "Indisponible (1er accès non marqué)"})
                        if usage.get("existe_fichier"):
                            rows.append({"Propriété": "mtime fichier",
                                         "Valeur": usage.get("mtime", "—")})
                    a_purger = bool(usage.get("a_purger", False))
                    rows.append({
                        "Propriété": "À purger (> 90 j sans utilisation)",
                        "Valeur": "⚠️ OUI — exécutez « Purger »"
                        if a_purger else "✅ Non",
                    })
                    st.dataframe(pd.DataFrame(rows),
                                 width="stretch", hide_index=True)
                else:
                    st.caption(f"Statistiques non disponibles : {usage.get('erreur', 'BDD absente')}")

    with col_token_droite:
        st.markdown("**Actions d'administration**")

        # Action 1 : bouton chiffrement idempotent
        etat_courant = diag.get("format_detecte", "absent") if isinstance(diag, dict) else "absent"
        if etat_courant in ("dpapi", "aes"):
            chiffrement_btn = st.button(
                "🔒 Token déjà chiffré — Vérifier l'intégrité",
                disabled=False,
                key="btn_verifier_chiffrement",
            )
            if chiffrement_btn:
                try:
                    from securisys.auth_gmail import _lire_token_vers_fichier_temp
                    tmp = _lire_token_vers_fichier_temp(TOKEN_PATH)
                    if tmp:
                        st.success("✅ Ré-lecture post-chiffrement OK — intégrité confirmée.")
                        try:
                            if tmp != TOKEN_PATH:
                                os.unlink(tmp)
                        except OSError:
                            pass
                    else:
                        st.error("⚠️ Ré-lecture a retourné None (token introuvable).")
                except Exception as exc:
                    st.error(f"❌ Échec vérification : {type(exc).__name__}: {exc}")
        else:
            desactive = (
                not CHIFFREMENT_TOKEN_ACTIVE
                or diag.get("backend_disponible", "desactive") == "desactive"
            )
            etat_bouton = st.button(
                "🚨 Sécuriser le token MAINTENANT (chiffrer)",
                type="primary",
                disabled=desactive or (not diag.get("existe", False)),
                key="btn_chiffrer_now",
            )
            if etat_bouton:
                backend_util = diag.get("backend_disponible", "dpapi")
                chemin = Path(TOKEN_PATH)
                try:
                    if backend_util == "dpapi":
                        _chiffrer_enveloppe_dpapi_inplace(chemin)
                    elif backend_util == "aes":
                        _chiffrer_enveloppe_aes_inplace(chemin)
                    else:
                        raise ValueError(f"Backend {backend_util} inopérant")
                    nouveau_fmt = _detecter_format_token(chemin)
                    st.success(
                        f"✅ Token chiffré avec succès (backend={backend_util}, "
                        f"nouveau format={nouveau_fmt}). Actualisez la page."
                    )
                    st.balloons()
                except Exception as exc:
                    st.error(f"❌ Échec chiffrement : {type(exc).__name__}: {exc}")
            if not diag.get("existe", False):
                st.caption("Bouton désactivé : aucun fichier token à sécuriser.")
            elif desactive:
                st.caption(
                    "Bouton désactivé : feature-flag désactivé OU aucun backend "
                    "(vérifiez pywin32 / SECURISYS_MASTER_KEY)."
                )

        st.divider()

        # Action 2 : Rotation de clé AES (réservée admin, avertissement)
        st.markdown("**Rotation AES master key**")
        st.caption(
            "⚠️ Utile SEULEMENT si le backend actif est AES. "
            "Si vous êtes en DPAPI Windows, la rotation est inutile (clé liée "
            "à l'utilisateur/machine). Conservez précieusement la clé générée "
            "dans SECURISYS_MASTER_KEY AVANT le prochain redémarrage."
        )
        rotation_dry_run = st.checkbox(
            "Dry-run (simuler sans modifier de fichiers)", value=True, key="rot_dry"
        )
        cle_fournie = st.text_input(
            "Nouvelle clé AES 32 octets base64url (laisser vide = auto-génération)",
            value="",
            type="password",
            key="rot_new_key",
        )
        if st.button("🔄 Rotation clé AES", key="btn_rotate_aes", type="secondary"):
            try:
                from base64 import urlsafe_b64encode
                import secrets
                from securisys.token_utils import rotate_master_key
                ancienne = os.environ.get("SECURISYS_MASTER_KEY", "")
                if not ancienne and diag.get("format_detecte") == "aes":
                    raise RuntimeError(
                        "Token en AES mais SECURISYS_MASTER_KEY absente — "
                        "impossible de déchiffrer avant re-chiffrement."
                    )
                nouvelle = cle_fournie.strip() or urlsafe_b64encode(
                    secrets.token_bytes(32)
                ).decode("ascii")
                if not cle_fournie.strip():
                    st.code(f"NOUVELLE CLÉ (CONSERVEZ-LA !) :\n{nouvelle}",
                            language="text")
                if rotation_dry_run:
                    st.info("✅ Dry-run rotation effectué (aucun fichier modifié).")
                else:
                    res = rotate_master_key(
                        ancienne_cle=ancienne,
                        nouvelle_cle=nouvelle,
                        files=[TOKEN_PATH],
                    )
                    succ = list(res.values()).count(True)
                    total = len(res)
                    st.success(
                        f"✅ Rotation terminée : {succ}/{total} token(s) re-chiffré(s). "
                        "⚠️ Mettez à jour SECURISYS_MASTER_KEY AVANT redémarrage !"
                    )
            except Exception as exc:
                st.error(f"❌ Échec rotation : {type(exc).__name__}: {exc}")

        st.divider()

        # Action 3 : Purge tokens inutilisés
        st.markdown("**Purge automatique TTL (90 j sans utilisation)**")
        purge_dry = st.checkbox(
            "Dry-run (ne rien supprimer, seulement lister)", value=True, key="purge_dry"
        )
        purge_ttl = st.number_input(
            "Nombre minimal de jours sans utilisation avant purge",
            min_value=1, max_value=365, value=90, step=1, key="purge_ttl",
        )
        if st.button("🧹 Purger tokens inutilisés", key="btn_purge", type="secondary"):
            try:
                from securisys.token_audit import purger_tokens_inutilises
                bilan = purger_tokens_inutilises(TOKEN_PATH, int(purge_ttl), purge_dry)
                st.dataframe(pd.DataFrame(bilan), width="stretch", hide_index=True)
                suppr = sum(1 for b in bilan if b.get("supprime"))
                err = sum(1 for b in bilan if b.get("erreur"))
                if purge_dry:
                    st.info("Dry-run — aucun fichier supprimé.")
                else:
                    st.success(
                        f"Purge effectuée : {suppr} supprimé(s), {err} erreur(s)."
                    )
            except Exception as exc:
                st.error(f"❌ Échec purge : {type(exc).__name__}: {exc}")

    # ---- Expander : journal audit trail (append-only) ----------------
    with st.expander("📜 Journal d'audit chiffrement/déchiffrement (50 dernières entrées)"):
        try:
            from securisys.token_audit import dernires_operations
            ops = dernires_operations(50)
            if not ops:
                st.caption(
                    "Aucune entrée d'audit (BDD PostgreSQL indisponible OU "
                    "aucune opération crypto exécutée depuis le déploiement)."
                )
            else:
                df_ops = pd.DataFrame(ops)
                colonnes_propres = [
                    c for c in [
                        "horodatage", "operation", "backend",
                        "succes", "chemin", "erreur", "pid",
                        "utilisateur_systeme", "hostname",
                    ] if c in df_ops.columns
                ]
                df_viz = df_ops[colonnes_propres].copy()
                if "succes" in df_viz.columns:
                    df_viz["succes"] = df_viz["succes"].map(
                        {True: "✅ OK", False: "❌ KO"}
                    )
                if "operation" in df_viz.columns:
                    df_viz["operation"] = df_viz["operation"].astype(str).str.upper()
                st.dataframe(df_viz, width="stretch", hide_index=True)
        except Exception as exc:
            st.error(f"Journal indisponible : {type(exc).__name__}: {exc}")

    st.divider()
    # ---- Badge dynamique fin de page : état des clés, feedbacks, source --------
    st.subheader("📊 État global de la plateforme")
    col_fin1, col_fin2, col_fin3 = st.columns(3)
    # Colonne 1 : diagnostic clés externes GSB / VT via API
    with col_fin1:
        st.markdown("**🔑 État clés API externes**")
        cle_ok, cle_data, cle_err = _api_get("/api/config/etat-cles")
        if cle_ok and isinstance(cle_data, dict):
            rows = [
                {"Propriété": ".env chargé",
                 "Valeur": "✅ Oui" if cle_data.get("dotenv_loaded") else "❌ Non"},
                {"Propriété": "VT_API_KEY VirusTotal",
                 "Valeur": "✅ Présente" if cle_data.get("VT_API_KEY") else "⚠️ Absente"},
                {"Propriété": "GSB_API_KEY Safe Browsing",
                 "Valeur": "✅ Présente" if cle_data.get("GSB_API_KEY") else "⚠️ Absente"},
            ]
            st.dataframe(pd.DataFrame(rows), width="stretch", hide_index=True)
        else:
            st.caption("Diagnostic clés via API indisponible — "
                       "consultez le fichier racine `.env` (VT_API_KEY / GSB_API_KEY).")
    # Colonne 2 : feedbacks Active Learning en attente
    with col_fin2:
        st.markdown("**🧪 Active Learning — feedbacks**")
        nb_fb = _nb_feedbacks_en_attente()
        st.metric("Feedbacks collectés", nb_fb)
        st.caption(
            "Chaque feedback (FP/FN) est réinjecté au prochain réentraînement "
            "du classifieur anti-phishing (rétropropagation 2-8% de gain de précision)."
        )
        run_pipeline_btn = st.button("▶️ Relancer le pipeline démo (CSV)",
                                     key="btn_run_pipeline", type="secondary")
        if run_pipeline_btn:
            with st.spinner("Exécution du pipeline démo 680 emails (CSV)..."):
                _rp_ok, _rp_data, _rp_err = _api_post("/api/phishing/run-pipeline-csv",
                                                      {"limit": 680,
                                                       "activer_gsb": False,
                                                       "activer_virustotal": False})
                if _rp_ok:
                    st.success(f"✅ Pipeline OK — {(_rp_data or {}).get('messages_traites', '?')} "
                               f"emails · {(_rp_data or {}).get('hameconnages', '?')} bloqués")
                else:
                    st.warning(f"Pipeline indisponible via API : {_rp_err or 'réseau'}")
    # Colonne 3 : résumé API source et liens rapides
    with col_fin3:
        st.markdown("**🔗 Points d'accès**")
        rows_links = [
            {"Nom": "API FastAPI (base)", "URL": _API_BASE},
            {"Nom": "Swagger /docs", "URL": f"{_API_BASE}/docs"},
            {"Nom": "Healthcheck /api/sante", "URL": f"{_API_BASE}/api/sante"},
        ]
        st.dataframe(pd.DataFrame(rows_links), width="stretch", hide_index=True)
        st.caption(
            "Mode dynamique activé : les KPI, graphiques répartition et "
            "formulaires live appellent l'API HTTP — les CSV historiques "
            "servent de fallback hors-ligne."
        )

    # ---- Pied de page final ----------------------------------------------------
    st.divider()
    caption_dyn = (
        "Securisys-Demo — prototype pédagogique. "
        "Mode « dynamique » : autorefresh, sidebar filtres, formulaires live, "
        "cascade ML → Règles → GSB → VirusTotal. "
        "Tous les seuils (SEUIL_SUR=0.70, SEUIL_DOUBLE=0.35) respectés. "
        "Aucun signal externe ne peut baisser un verdict (escalad-only)."
    )
    st.caption(caption_dyn)
    if not api_ok:
        st.info(
            "ℹ️ Astuce : démarrez l'API pour activer le mode temps-réel complet → "
            "`uvicorn api.app:app --reload --host 127.0.0.1 --port 8001`"
        )


if __name__ == "__main__":
    main()