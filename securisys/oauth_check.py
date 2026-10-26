#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
securisys.oauth_check — Diagnostic OAuth2 Gmail + first-run interactif
======================================================================

Lance-moi en CLI si tu veux diagnostiquer précisément ce qui bloque
l'authentification Gmail (credentials, modules, erreurs navigateur) :

    python -m securisys.oauth_check
    python -m securisys.oauth_check --try-auth   # lance le flow navigateur

Retours lisibles, avec la cause et la correction pour chaque erreur
classique de Google Cloud OAuth2 (scope, utilisateurs test, redirect_uri,
application non vérifiée, token corrompu, etc.)

Écrit un rapport complet dans _rapport_oauth_diagnostic.json à la racine
(pour lecture par TRAE via Read tool).
"""

from __future__ import annotations

import json
import os
import sys
import traceback
from pathlib import Path
from typing import Any

RACINE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(RACINE))

RAPORT_PATH = RACINE / "_rapport_oauth_diagnostic.json"

# ----------------------------------------------------------------------
# Phase 1 — Modules Google
# ----------------------------------------------------------------------
def diagnostiquer_modules() -> dict[str, Any]:
    resultats: dict[str, Any] = {"ok": True, "modules": {}, "erreurs": []}
    modules = {
        "googleapiclient.discovery": "google-api-python-client",
        "google_auth_oauthlib.flow": "google-auth-oauthlib",
        "google.auth.transport.requests": "google-auth-httplib2",
        "google.oauth2.credentials": "google-auth (fourni avec -httplib2)",
    }
    for import_py, paquet_pip in modules.items():
        try:
            __import__(import_py)
            resultats["modules"][import_py] = {
                "present": True, "paquet_pip": paquet_pip,
            }
        except Exception as exc:
            resultats["modules"][import_py] = {
                "present": False, "paquet_pip": paquet_pip,
                "erreur": f"{type(exc).__name__}: {exc}",
            }
            resultats["ok"] = False
            resultats["erreurs"].append(
                f"pip install {paquet_pip}  ←  {type(exc).__name__}: {exc}"
            )
    return resultats

# ----------------------------------------------------------------------
# Phase 2 — Credentials JSON structure
# ----------------------------------------------------------------------
def diagnostiquer_credentials(creds_path: Path) -> dict[str, Any]:
    resultats: dict[str, Any] = {"ok": False, "chemin": str(creds_path), "erreurs": []}
    if not creds_path.is_file():
        resultats["erreurs"].append(
            "Fichier credentials absent. Chemin attendu : "
            f"{creds_path}. Renomme ton téléchargement Google Cloud "
            "en 'gmail_credentials.json' et dépose-le à la racine du projet."
        )
        return resultats
    try:
        data = json.loads(creds_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        resultats["erreurs"].append(f"Credentials JSON invalide : {exc}")
        return resultats

    top = set(data.keys())
    if "installed" in top:
        resultats["type"] = "installed (Application de bureau) ✅"
        payload = data["installed"]
        attendus = ["client_id", "client_secret", "auth_uri", "token_uri", "redirect_uris"]
    elif "web" in top:
        resultats["type"] = "web (Application Web) ❌"
        payload = data["web"]
        attendus = ["client_id", "client_secret", "auth_uri", "token_uri", "redirect_uris"]
        resultats["erreurs"].append(
            "Type 'web' (application Web) détecté — mais ce projet utilise "
            "InstalledAppFlow.run_local_server(). Il faut RECRÉER un credential "
            "de type « Application de bureau » (Desktop app) dans Google Cloud "
            "→ Identifiants → + Créer identifiants → ID client OAuth 2.0 → "
            "Type d'application : Application de bureau."
        )
    else:
        resultats["erreurs"].append(
            f"Structure credentials inconnue. Attend 'installed' ou 'web', "
            f"obtenu : {sorted(top)}"
        )
        return resultats

    resultats["champs"] = {}
    for champ in attendus:
        val = payload.get(champ)
        if not val:
            resultats["erreurs"].append(
                f"Champ manquant dans credentials : '{champ}'"
            )
            resultats["champs"][champ] = None
        else:
            if champ == "client_id":
                resultats["champs"][champ] = (
                    f"✓ {str(val)[:22]}… (longueur={len(str(val))})"
                )
            elif champ == "client_secret":
                resultats["champs"][champ] = (
                    f"✓ secret={str(val)[:6]}… (masqué, longueur={len(str(val))})"
                )
            elif champ == "redirect_uris":
                resultats["champs"][champ] = val
                if "installed" in top and not any(
                    u.startswith("http://localhost") for u in val
                ):
                    resultats["erreurs"].append(
                        "redirect_uris installé doit contenir 'http://localhost'. "
                        f"Obtenu : {val}. Google Cloud n'autorise pas d'autre URI "
                        "pour une app bureau — recrée le credential."
                    )
            else:
                resultats["champs"][champ] = val

    if not resultats["erreurs"]:
        resultats["ok"] = True
    return resultats

# ----------------------------------------------------------------------
# Phase 3 — État token + chiffrement
# ----------------------------------------------------------------------
def diagnostiquer_token(token_path: Path) -> dict[str, Any]:
    resultats: dict[str, Any] = {"ok": False, "chemin": str(token_path), "erreurs": []}
    try:
        from securisys.auth_gmail import (
            _detecter_format_token,
            TOKEN_PATH,
            _choisir_backend_chiffrement,
            CHIFFREMENT_TOKEN_ACTIVE,
        )
    except Exception as exc:
        resultats["erreurs"].append(
            f"Échec import auth_gmail: {type(exc).__name__}: {exc}"
        )
        return resultats

    fmt = _detecter_format_token(token_path)
    resultats["existe"] = token_path.is_file()
    resultats["format_detecte"] = fmt
    resultats["chiffrement_actif_flag"] = CHIFFREMENT_TOKEN_ACTIVE
    resultats["backend_chiffrement"] = _choisir_backend_chiffrement()

    if not token_path.is_file():
        resultats["note"] = (
            "Token absent : normal avant le 1er OAuth. Une fois le flow "
            "navigateur passé, il sera écrit automatiquement CHIFFRÉ (DPAPI/AES)."
        )
    resultats["ok"] = True
    return resultats

# ----------------------------------------------------------------------
# Phase 4 — Appel réel get_gmail_service (flow navigateur)
# ----------------------------------------------------------------------
def tenter_authentification_reelle(creds_path: Path, token_path: Path,
                                  interactive: bool = False) -> dict[str, Any]:
    resultats: dict[str, Any] = {"ok": False, "etape": "init", "erreurs": []}
    if not interactive:
        resultats["note"] = (
            "Mode non-interactif : flow navigateur SKIPPÉ. "
            "Relance avec --try-auth pour déclencher InstalledAppFlow dans "
            "ton navigateur par défaut."
        )
        resultats["ok"] = None  # N/A
        return resultats

    try:
        from securisys.auth_gmail import get_gmail_service
        resultats["etape"] = "avant_get_gmail_service"
        print("🔐 Lancement du flow OAuth2 Gmail — ton navigateur va s'ouvrir...")
        print("   → Autorise l'application puis reviens dans ce terminal.")
        svc = get_gmail_service(creds_path=str(creds_path),
                                token_path=str(token_path))
        resultats["etape"] = "service_construit"
        resultats["ok"] = True

        # Appel réel pour confirmer (lecture profil — pas d'écriture)
        profile = svc.users().getProfile(userId="me").execute()
        resultats["email"] = profile.get("emailAddress")
        resultats["messagesTotal"] = profile.get("messagesTotal")
        resultats["threadsTotal"] = profile.get("threadsTotal")
        resultats["historiqueId"] = profile.get("historyId")
        resultats["etape"] = "appel_getProfile_reussi"
    except FileNotFoundError as exc:
        resultats["erreurs"].append(f"{type(exc).__name__}: {exc}")
        resultats["correction"] = (
            "Vérifie que gmail_credentials.json est bien à la racine et que "
            "sa structure contient 'installed' (cf Phase 2)."
        )
    except Exception as exc:
        tb = traceback.format_exc(limit=6)
        resultats["traceback"] = tb
        msg = str(exc)
        erreur_typmee = False

        # --- Mapping erreurs classiques + corrections ---
        if "Scope has not been approved" in msg or "scopes" in msg.lower() and "approved" in msg.lower():
            resultats["erreurs"].append(
                "[ERR-403 SCOPE] Scope gmail.readonly non approuvé dans Google Cloud."
            )
            resultats["correction"] = (
                "Console Google → APIs et services → Écran de consentement OAuth → "
                "onglet Autorisations → AJOUTER DES AUTORISATIONS → Gmail API → "
                "cocher 'auth/gmail.readonly' (https://www.googleapis.com/auth/gmail.readonly) "
                "→ Mettre à jour. PUIS onglet Utilisateurs test → AJOUTER → ton email."
            )
            erreur_typmee = True
        if ("access_denied" in msg.lower() or "Access denied" in msg) and "admin" not in msg.lower():
            resultats["erreurs"].append(
                "[ERR-403 ACCESS_DENIED] Tu as refusé la permission OU ton compte n'est "
                "pas dans Utilisateurs test."
            )
            resultats["correction"] = (
                "1) Écran consentement → Utilisateurs test : AJOUTER ton email Gmail. "
                "2) Relance — dans la popup : Paramètres avancés → Accéder à Securisys Demo."
            )
            erreur_typmee = True
        if "redirect_uri_mismatch" in msg:
            resultats["erreurs"].append(
                "[ERR-REDIRECT_MISMATCH] URI de retour non autorisée par Google."
            )
            resultats["correction"] = (
                "Type credential doit être 'Application de bureau' (pas Web). "
                "Si tu as une app bureau, redirect_uris=['http://localhost'] est suffisant. "
                "Supprime/recrée le credential dans Google Cloud → type: 'Application de bureau'."
            )
            erreur_typmee = True
        if "Admin Policy" in msg or "admin approval" in msg.lower():
            resultats["erreurs"].append(
                "[ERR-ADMIN_POLICY] Compte Workspace (entreprise/école) : "
                "l'administrateur interdit les applications externes."
            )
            resultats["correction"] = (
                "Utilises un compte Gmail classique (@gmail.com), OU contacte l'admin "
                "Workspace pour whitelister l'app OAuth."
            )
            erreur_typmee = True
        if "invalid_grant" in msg.lower() or "Token has been expired" in msg or "revoked" in msg.lower():
            resultats["erreurs"].append(
                "[ERR-INVALID_GRANT] Token expiré, révoqué ou refresh_token invalide."
            )
            resultats["correction"] = (
                f"Supprime le fichier token : {token_path} puis relance le flow."
            )
            erreur_typmee = True
        if "disabled" in msg.lower() and ("gmail api" in msg.lower() or "Gmail API" in msg):
            resultats["erreurs"].append(
                "[ERR-API_DISABLED] Gmail API n'est pas activée sur ton projet."
            )
            resultats["correction"] = (
                "Google Cloud → Barre recherche → 'Gmail API' → bouton ACTIVER."
            )
            erreur_typmee = True

        if not erreur_typmee:
            resultats["erreurs"].append(
                f"[ERR INCONNUE] {type(exc).__name__}: {msg}"
            )
            resultats["correction"] = (
                "Copie-colle le traceback ci-dessous dans TRAE (message utilisateur) "
                "pour diagnostic poussé."
            )
    return resultats

# ----------------------------------------------------------------------
# Rapport synthétique
# ----------------------------------------------------------------------
def main() -> int:
    interactive = "--try-auth" in sys.argv

    from securisys.auth_gmail import CREDS_PATH, TOKEN_PATH
    cp = Path(CREDS_PATH)
    tp = Path(TOKEN_PATH)

    rapport: dict[str, Any] = {
        "date_diagnostic_str": __import__("datetime").datetime.now().isoformat(),
        "racine_projet": str(RACINE),
        "pid": os.getpid(),
        "python": sys.version.split("\n")[0],
        "phases": {
            "modules": diagnostiquer_modules(),
            "credentials": diagnostiquer_credentials(cp),
            "token": diagnostiquer_token(tp),
            "authentification": tenter_authentification_reelle(cp, tp, interactive=interactive),
        }
    }

    # Code de retour shell : 0 si tout est OK (même si authentification n'a
    # pas été tentée en mode non interactif on renvoie 0 pour les modules/
    # credentials OK)
    modules_ok = rapport["phases"]["modules"]["ok"]
    creds_ok = rapport["phases"]["credentials"]["ok"]
    global_ok = modules_ok and creds_ok

    # Pretty print console
    print()
    print("=" * 72)
    print("🔎 RAPPORT DIAGNOSTIC OAUTH2 GMAIL — Securisys")
    print("=" * 72)
    for nom, phase in rapport["phases"].items():
        ok = phase.get("ok")
        symbole = {True: "✅", False: "❌", None: "🟡"}.get(ok, "🟡")
        print(f"\n{symbole} PHASE {nom.upper()}")
        for cle, val in phase.items():
            if cle in ("ok", "erreurs", "traceback"):
                continue
            if isinstance(val, dict):
                for scl, svl in val.items():
                    print(f"    • {cle}.{scl}: {svl}")
            else:
                print(f"    • {cle}: {val}")
        for err in phase.get("erreurs", []):
            print(f"    ❌ ERREUR : {err}")
        corr = phase.get("correction")
        if corr:
            print(f"    🔧 CORRECTION : {corr}")
        note = phase.get("note")
        if note:
            print(f"    ℹ️  NOTE : {note}")
    print()
    RAPORT_PATH.write_text(json.dumps(rapport, indent=2, ensure_ascii=False,
                                      default=str), encoding="utf-8")
    print(f"📁 Rapport complet écrit : {RAPORT_PATH}")
    if global_ok:
        print("💡 Prêt pour OAuth. Relance avec :  python -m securisys.oauth_check --try-auth")
        return 0
    print("⛔ Corrige les erreurs listées avant de relancer --try-auth.")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
