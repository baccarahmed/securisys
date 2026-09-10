#!/usr/bin/env python3
# -*- coding: utf-8
"""
pipeline.py — Pipeline d'ingestion Gmail (Phase 3, etape 5)
================================================================
Plateforme de securisation d'entreprise -- Prototype
Phase 3, etape 5.
"""

from __future__ import annotations
import os, sys, json, hashlib, base64
from datetime import datetime, timezone
from pathlib import Path

import pandas as pd
RACINE = Path(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, str(RACINE))

from extractors import (tous_les_liens, nettoyer_url, liens_depuis_html,
    urls_texte_brut)
from reputation import (url_reputation_virustotal, analyse_corp_phishing)
from agrégateur import _agreger_verdicts

from phishing_classifier.predict import classe, termes_qui_penchent
from phishing_classifier import regles_domaines as rd

DB_CONFIG = {
    "host": os.environ.get("SECURISYS_DB_HOST", "localhost"),
    "port": int(os.environ.get("SECURISYS_DB_PORT", "55432")),
    "dbname": os.environ.get("SECURISYS_DB_NAME", "securisys_demo"),
    "user": os.environ.get("SECURISYS_DB_USER", "app_observateur"),
    "password": os.environ.get("SECURISYS_DB_PASSWORD", "mdp_observateur_demo"),
    "sslmode": os.environ.get("SECURISYS_DB_SSLMODE", "verify-full"),
    "sslrootcert": os.environ.get(
        "SECURISYS_DB_SSLROOTCERT",
        RACINE / "docker" / "tls" / "ca.crt",
    ),
}

GMAIL_SCOPES = ["https://www.googleapis.com/auth/gmail.readonly"]

SEUIL_SUR = 0.70
SEUIL_DOUBLE = 0.35


def _calculer_hash_fichier(chemin):
    h = hashlib.sha256()
    with open(chemin, "rb") as f:
        for chunk in iter(lambda: f.read(8192), b""):
            h.update(chunk)
    return h.hexdigest()


def _est_piece_jointe_sensible(nom_fichier):
    extensions_sensibles = {
        ".exe", ".scr", ".bat", ".cmd", ".com", ".pif",
        ".sh", ".bash", ".zsh", ".py", ".pl", ".rb",
        ".js", ".vbs", ".dmg", ".pkg", ".app", ".apk", ".ipa",
    }
    return Path(nom_fichier).suffix.lower() in extensions_sensibles


def _analyser_url_sandbox(url):
    url_nettoyé = nettoyer_url(url)
    if not url_nettoyé:
        return {"url": url_nettoyé, "risk_level": "unknown", "risques": []}
    rep = url_reputation_virustotal(url_nettoyé, api_key=None)
    signal_rd = rd.analyser(url_nettoyé)
    risques = []
    if rep.get("positives", 0) > 0:
        risques.append("VirusTotal: {} détections".format(rep.get("positives", 0)))
    if ".top" in url_nettoyé.lower() or ".xyz" in url_nettoyé.lower():
        risques.append("TLD suspects (.top, .xyz, .buzz)")
    risques_libres = [m for m in ["login", "secure", "admin", "compte", "bank"] if m in url_nettoyé.lower()]
    if risques_libres:
        risques.append("Libellé usurpation: {}".format(", ".join(risques_libres)))
    if rep.get("category") == "malicious":
        risques.append("Catégorie malice VirusTotal")
    risk_level = "élevé" if risques else "modéré" if rep.get("positives", 0) > 0 else "faible"
    return {
        "url": url_nettoyé,
        "risk_level": risk_level,
        "risques": risques,
        "domaines_suspects": list(signal_rd.get("domaines_suspects", set())),
        "reputation": rep.get("category", "unknown"),
    }


def _analyser_piece_jointe(chemin_fichier):
    if not Path(chemin_fichier).exists():
        return {"existe": False, "risk": "unknown"}
    chemin = Path(chemin_fichier)
    nom = chemin.name
    taille = chemin.stat().st_size
    hash_val = _calculer_hash_fichier(str(chemin))
    est_sensible = _est_piece_jointe_sensible(nom)
    risques = []
    if est_sensible:
        risques.append("Extension sensible : {}".format(nom))
    if taille > 10_000_000:
        risques.append("Taille volumineuse : {} Mo".format(taille // (1024*1024)))
    if not est_sensible and taille > 0:
        risques.append("Fichier inoffensif ({} Ko".format(taille // 1024))
    return {
        "existe": True,
        "nom": nom,
        "taille_octets": taille,
        "hash_sha256": hash_val,
        "extension_sensible": est_sensible,
        "risk_level": "élevé" if est_sensible else "faible",
        "risques": risques,
    }


def _extraire_metadonnees_email(msg):
    payload = msg.get("payload", {})
    headers = payload.get("headers", [])
    ext = {}
    for header in headers:
        name = header.get("name", "").lower()
        value = header.get("value", "")
        if name == "from":
            ext["expediteur"] = value
        elif name == "date":
            ext["date_reception"] = value
        elif name == "subject":
            ext["sujet"] = value
    body = ""
    parts = payload.get("parts", [])
    if parts:
        for part in parts:
            mime = part.get("mimeType", "")
            data = part.get("body", {}).get("data", "")
            if mime == "text/plain" and data:
                body = base64.urlsafe_b64decode(data).decode("utf-8", errors="replace")
                break
        if not body:
            for part in parts:
                mime = part.get("mimeType", "")
                data = part.get("body", {}).get("data", "")
                if mime == "text/html" and data:
                    body = base64.urlsafe_b64decode(data).decode("utf-8", errors="replace")
                    break
    else:
        body_data = payload.get("body", {}).get("data", "")
        if body_data:
            body = base64.urlsafe_b64decode(body_data).decode("utf-8", errors="replace")
    ext["corps"] = body
    return ext


def analyser_email_depuis_msg(msg, piecesJointes=None):
    meta = _extraire_metadonnees_email(msg)
    texte = meta.get("corps", "") if meta else ""
    sujet = meta.get("sujet", "") if meta else ""
    
    if not texte:
        p = 0.0
        verdict = "SAIN"
        top_termes = []
    else:
        p, verdict, top_termes = classe(texte, None, None)
        signal_rd = rd.analyser(texte)
        marque = signal_rd.get("marque", False)
        verdict = rd.requalifier(verdict, marque)
    
    resultat_agregat = _agreger_verdicts(
        probabilite=p if texte else 0.0,
        signal_domaine_marque=marque,
        alerte_forest=False,
        alerte_playbook=False,
    )
    
    liens_bruts = tous_les_liens(texte) if texte else []
    liens_nettoyés = [nettoyer_url(l) for l in liens_bruts if l]
    
    analyse_urls = []
    for lien in liens_nettoyés:
        if lien.startswith("http://") or lien.startswith("https://"):
            analyse_urls.append(_analyser_url_sandbox(lien))
        else:
            analyse_urls.append({
                "url": lien, "risk_level": "unknown", "risques": [],
                "domaines_suspects": [], "reputation": "unknown",
            })
    
    analyse_pieces = []
    if piecesJointes:
        for chemin in piecesJointes:
            analyse_pieces.append(_analyser_piece_jointe(chemin))
    
    hash_corps = hashlib.sha256(texte.encode("utf-8") if texte else b"").hexdigest() if texte else ""
    
    resultat_agregat_final = _agreger_verdicts(
        probabilite=p if texte else 0.0,
        signal_domaine_marque=marque if texte else False,
        alerte_forest=False, alerte_playbook=False,
    )
    
    return {
        "sujet": sujet,
        "expediteur": meta.get("expediteur", "") if meta else "",
        "date_reception": meta.get("date_reception", "") if meta else "",
        "verdict_texte": verdict,
        "score_phishing": p if texte else 0.0,
        "verdict_final": resultat_agregat["verdict"],
        "commentaire": resultat_agregat["commentaire"],
        "termes_votants": top_termes[:5] if top_termes else [],
        "liens_detectés": liens_nettoyés,
        "piecesJointes_analyse": analyse_pieces,
        "domaines_suspects": signal_rd.get("domaines_suspects", set()) if texte else set(),
        "raisons_signal": signal_rd.get("raisons", []) if texte else [],
        "hash_sha256": hash_corps,
        "date_analyse": datetime.now(timezone.utc).isoformat(),
    }


def _get_gmail_service():
    from googleapiclient.discovery import build
    from google_auth_oauthlib.flow import InstalledAppFlow
    from google.auth.transport.requests import Request
    from google.oauth2.credentials import Credentials
    token_path = os.environ.get("GMAIL_TOKEN_PATH", RACINE / ".gmail_token.json")
    credentials_path = os.environ.get("GMAIL_CREDENTIALS_PATH", RACINE / "gmail_credentials.json")
    required_scopes = GMAIL_SCOPES
    creds = None
    if os.path.exists(token_path):
        from google.oauth2.credentials import Credentials
        creds = Credentials.from_authorized_user_file(token_path, required_scopes)
    if not creds or not creds.valid:
        if creds and creds.expired and creds.refresh_token:
            from google.auth.transport.requests import Request
            creds.refresh(Request())
        else:
            from google_auth_oauthlib.flow import InstalledAppFlow
            flow = InstalledAppFlow.from_client_secrets_file(credentials_path, required_scopes)
            creds = flow.run_local_server(port=0)
        with open(token_path, "w") as token:
            token.write(creds.to_json())
    return build("gmail", "v1", credentials=creds, static_discovery=False)


def executer_pipeline(limit=5, max_results=20, piecesJointes=None):
    import psycopg2
    try:
        service = _get_gmail_service()
    except Exception as e:
        print("Impossible de se connecter à Gmail API: {}".format(e))
        return 0
    print("Récupération jusqu'à {} emails...".format(max_results))
    results = service.users().messages().list(userId="me", maxResults=min(limit, max_results)).execute()
    messages = results.get("messages", [])
    if not messages:
        print("Aucun email trouvé.")
        return 0
    try:
        conn = psycopg2.connect(**DB_CONFIG)
        conn.autocommit = False
        cur = conn.cursor()
    except Exception as e:
        print("Impossible de se connecter à la base de données: {}".format(e))
        return 0
    stockés = 0
    for msg in messages:
        try:
            msg_detail = service.users().messages().get(userId="me", id=msg["id"]).execute()
            meta = _extraire_metadonnees_email(msg_detail)
            donnees_analyse = {
                "expediteur": meta.get("expediteur", ""),
                "date_reception": meta.get("date_reception", ""),
                "corps": meta.get("corps", ""),
            }
            analyse = analyser_email_depuis_msg(meta, piecesJointes)
            cur.execute("""INSERT INTO emails_analyses
                (message_id_gmail, date_reception, expediteur, verdict_texte,
                score_phishing, verdict_final, commentaire, termes_votants,
                liens_detectés, domaines_suspects, raisons_signal,
                hash_sha256, date_analyse, piecesJointes_analyse)
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)""",
                (msg["id"], meta.get("date_reception"), meta.get("expediteur"),
                    analyse["verdict_texte"], analyse["score_phishing"],
                    analyse["verdict_final"], analyse["commentaire"],
                    json.dumps(analyse.get("termes_votants", [])),
                    json.dumps(analyse.get("liens_detectés", [])),
                    json.dumps(analyse.get("domaines_suspects", [])),
                    json.dumps(analyse.get("raisons_signal", [])),
                    analyse.get("hash_sha256", ""),
                    analyse.get("date_analyse"),
                    json.dumps(analyse.get("piecesJointes_analyse", [])),
                ))
            stockés += 1
        except Exception as e:
            print("Erreur sur email {}: {}".format(msg["id"], e))
            conn.rollback()
            continue
    conn.commit()
    cur.close()
    conn.close()
    print("Pipeline terminé : {} emails analysés et stockés en base.".format(stockés))
    return stockés


def main():
    import argparse
    parser = argparse.ArgumentParser(description="Pipeline d'ingestion Gmail (read-only)")
    parser.add_argument("--limit", type=int, default=5, help="Nombre maximal d'emails à analyser")
    parser.add_argument("--max", type=int, default=20, help="Limite supérieure du API Gmail")
    parser.add_argument("--piecesJointes", nargs="+", default=[], help="Chemins de pièces jointes à analyser")
    parser.add_argument("--test", action="store_true", help="Mode test : utilise données locales")
    args = parser.parse_args()
    if args.test:
        print("Mode test : utilisation de données locales...")
        import pandas as pd
        data_path = RACINE / "email_security" / "data" / "emails_2026.csv"
        if data_path.exists():
            df = pd.read_csv(data_path)
            print("Corpus existant : {} emails".format(len(df)))
            for _, row in df.head(args.limit).iterrows():
                print("  - {} : verdict={}".format(row.get("expediteur", "?"), row.get("verdict", "?")))
        else:
            print("Aucun fichier de données existant trouvé.")
    else:
        stockés = executer_pipeline(limit=args.limit, max_results=args.max, piecesJointes=args.piecesJointes)
        print("\nPipeline terminé : {} emails analysés et stockés.".format(stockés))


if __name__ == "__main__":
    main()