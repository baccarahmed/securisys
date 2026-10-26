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

from email_security.phishing_classifier.predict import classe, termes_qui_penchent
from email_security.phishing_classifier import regles_domaines as rd

# === Configuration PostgreSQL centralisée (DRY) ===
# Anciennement « DB_CONFIG » codé en dur avec mot de passe démo.
# Maintenant : ``securisys.db_config.configuration()`` (garde anti-défaut
# inclus + résolution des mots de passe par variables d'env).
from securisys.db_config import (  # noqa: E402
    CA_TLS,
    configuration,
    connexion_role,
    _mot_de_passe_role,
)


def db_config_complete(role: str = "app_observateur") -> dict:
    """Assemble le dict de connexion final {host, port, dbname, user,
    password, sslmode, sslrootcert} attendu par psycopg2 en un seul
    endroit, pour tout appelant qui aurait besoin du dict complet."""
    cfg = configuration()
    cfg["user"] = role
    cfg["password"] = _mot_de_passe_role(role)
    return cfg

# Valeur historique ``DB_CONFIG`` conservée pour la compatibilité avec
# d'autres modules l'utilisant (lecture seule, rôle observateur).
DB_CONFIG = db_config_complete("app_observateur")

GMAIL_SCOPES = ["https://www.googleapis.com/auth/gmail.readonly"]

SEUIL_SUR = 0.70
SEUIL_DOUBLE = 0.35


MODELE_PHISHING = None
VECTORISEUR_PHISHING = None


def _charger_modele_phishing():
    global MODELE_PHISHING, VECTORISEUR_PHISHING
    if MODELE_PHISHING is None:
        import joblib
        dossier = RACINE / "email_security" / "phishing_classifier"
        MODELE_PHISHING = joblib.load(dossier / "model.pkl")
        VECTORISEUR_PHISHING = joblib.load(dossier / "vectorizer.pkl")
    return MODELE_PHISHING, VECTORISEUR_PHISHING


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
        modele, vectoriseur = _charger_modele_phishing()
        p, verdict, top_termes, _ = classe(texte, modele, vectoriseur)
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


def _executer_pipeline_simulation(limit=5, max_results=20, piecesJointes=None):
    """
    Mode SIMULATION du pipeline Gmail : utilise le corpus CSV local
    ``emails_2026.csv`` pour reproduire l'analyse anti-phishing sans dépendre
    de ``googleapiclient`` ni de credentials OAuth2.

    Retourne (count, phishing_count, avg_probability, details) comme
    le dashboard, et journalise en console.
    """
    from email_security.phishing_classifier.predict import (
        classe,
        termes_qui_penchent,
    )
    import email_security.phishing_classifier.regles_domaines as rd
    from agrégateur import _agreger_verdicts
    from extractors import tous_les_liens, nettoyer_url

    modele_path = RACINE / "email_security" / "phishing_classifier" / "model.pkl"
    vectorizer_path = RACINE / "email_security" / "phishing_classifier" / "vectorizer.pkl"
    corpus_path = RACINE / "email_security" / "data" / "emails_2026.csv"

    if not (modele_path.exists() and vectorizer_path.exists()):
        print("[SIMULATION] Modèles anti-phishing absents. Lancez train_model.py.")
        return {
            "count": 0, "phishing_count": 0, "avg_probability": 0.0,
            "details": {}, "simulation": True,
            "erreur": "Modèles anti-phishing introuvables.",
        }
    if not corpus_path.exists():
        print("[SIMULATION] Corpus démo absent. Lancez simulate_emails.py.")
        return {
            "count": 0, "phishing_count": 0, "avg_probability": 0.0,
            "details": {}, "simulation": True,
            "erreur": "Corpus emails_2026.csv introuvable.",
        }

    import joblib
    modele = joblib.load(str(modele_path))
    vectoriseur = joblib.load(str(vectorizer_path))

    df_full = pd.read_csv(str(corpus_path), encoding="utf-8")
    # Échantillonnage stratifié pour garantir une représentation mixte
    # (sains + phishing) quelle que soit la valeur de `limit`.
    # Si le corpus est trié (sains en tête), un .head(limit) aurait
    # retourné 100 % de courriels SAINS → faux négatif lors de la démo.
    n_total = len(df_full)
    n_demandé = min(limit, max_results, n_total)
    if n_demandé <= 0:
        df = df_full.iloc[0:0]
    elif "label_phishing" in df_full.columns and n_demandé >= 4 and n_total >= n_demandé:
        n_phish = max(1, n_demandé // 3)
        phish = df_full[df_full["label_phishing"] == 1].head(n_phish)
        sain = df_full[df_full["label_phishing"] == 0].head(n_demandé - len(phish))
        df = pd.concat([sain, phish], axis=0, ignore_index=True)
    else:
        df = df_full.head(n_demandé)
    details: dict[int, dict] = {}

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
                probabilite=p, signal_domaine_marque=marque,
                alerte_forest=False, alerte_playbook=False,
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
            "hash_sha256": hashlib.sha256(texte.encode("utf-8")).hexdigest() if texte else "",
            "date_analyse": datetime.now(timezone.utc).isoformat(),
        }

    phishing_count = sum(
        1 for v in details.values()
        if v.get("verdict_final", "") in ("HAMEÇONNAGE", "SUSPECT")
    )
    avg_probability = (
        sum(v.get("score_phishing", 0.0) for v in details.values()) / len(details)
        if details else 0.0
    )

    print("[SIMULATION] {} emails analysés | {} suspect(s) | score moyen={:.1%}".format(
        len(details), phishing_count, avg_probability,
    ))
    for idx, v in details.items():
        print("  [{:>2}] {:<8} | {:<40} | score={:.2f} | {}".format(
            idx, v["verdict_final"], v["sujet"][:40], v["score_phishing"], v["expediteur"][:30],
        ))

    return {
        "count": len(details),
        "phishing_count": phishing_count,
        "avg_probability": avg_probability,
        "details": details,
        "simulation": True,
    }


def executer_pipeline(limit=5, max_results=20, piecesJointes=None, simulate=False):
    """
    Point d'entrée principal du pipeline Gmail.

    Si ``simulate=True`` OU si ``googleapiclient`` manque, bascule
    automatiquement en mode SIMULATION (corpus CSV local) afin de
    garantir que le workflow de classification est vérifiable sans
    dépendances Google.
    """
    import psycopg2

    if simulate:
        print("🔬 Mode SIMULATION explicitement demandé.")
        return _executer_pipeline_simulation(limit, max_results, piecesJointes)

    try:
        from securisys.auth_gmail import get_gmail_service
        service = get_gmail_service()
    except ModuleNotFoundError as exc:
        if "googleapiclient" in str(exc) or "google_auth" in str(exc) or "google.oauth2" in str(exc):
            print("⚠️ Module googleapiclient absent — bascule automatique en MODE SIMULATION.")
            print("   Détail de l'erreur: {}".format(exc))
            return _executer_pipeline_simulation(limit, max_results, piecesJointes)
        raise
    except Exception as e:
        print("Impossible de se connecter à Gmail API: {} — bascule en MODE SIMULATION.".format(e))
        return _executer_pipeline_simulation(limit, max_results, piecesJointes)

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
        print("Impossible de se connecter à la base de données: {} — poursuite sans stockage.".format(e))
        conn = None
        cur = None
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
            if cur is not None:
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
                        json.dumps(list(analyse.get("domaines_suspects", []))),
                        json.dumps(analyse.get("raisons_signal", [])),
                        analyse.get("hash_sha256", ""),
                        analyse.get("date_analyse"),
                        json.dumps(analyse.get("piecesJointes_analyse", [])),
                    ))
                stockés += 1
        except Exception as e:
            print("Erreur sur email {}: {}".format(msg.get("id", "?"), e))
            if conn is not None:
                conn.rollback()
            continue
    if conn is not None:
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
    parser.add_argument("--test", action="store_true", help="Mode test : utilise données locales (basique)")
    parser.add_argument("--simulate", action="store_true",
                        help="Mode SIMULATION complet : reproduit l'analyse anti-phishing "
                             "sur le corpus CSV local SANS dépendre de googleapiclient ni OAuth2.")
    args = parser.parse_args()
    if args.test:
        print("Mode test : utilisation de données locales...")
        data_path = RACINE / "email_security" / "data" / "emails_2026.csv"
        if data_path.exists():
            df = pd.read_csv(data_path)
            print("Corpus existant : {} emails".format(len(df)))
            for _, row in df.head(args.limit).iterrows():
                print("  - {} : verdict={}".format(row.get("expediteur", "?"), row.get("verdict", "?")))
        else:
            print("Aucun fichier de données existant trouvé.")
    else:
        resultat = executer_pipeline(
            limit=args.limit,
            max_results=args.max,
            piecesJointes=args.piecesJointes,
            simulate=args.simulate,
        )
        if isinstance(resultat, dict):
            print("\n[RÉSUMÉ SIMULATION] count={} | phishing={} | score_moyen={:.1%}".format(
                resultat.get("count", 0),
                resultat.get("phishing_count", 0),
                resultat.get("avg_probability", 0.0),
            ))
            if resultat.get("erreur"):
                print("[ERREUR SIMULATION] {}".format(resultat["erreur"]))
        else:
            print("\nPipeline terminé : {} emails analysés et stockés.".format(resultat))


if __name__ == "__main__":
    main()