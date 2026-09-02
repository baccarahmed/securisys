#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
planificateur.py — Cycle SIEM quotidien (socle du « temps réel »)
==================================================================
Plateforme de sécurisation d'entreprise — Prototype
Piste d'évolution 2 : une chaîne qui TOURNE TOUTE SEULE.

Différence d'avec « rejouer_demo.py » : ici on N'ENTRAÎNE RIEN. Les
modèles (Isolation Forest + playbook, TF-IDF/logit) ont déjà été appris
par la démo ; ce script ré-exécute chaque jour le parcours d'INFÉRENCE
d'un SOC qui veille sur le trafic qui vient d'arriver :
   
  1. lot frais inédit   → detect_anomalies.py --seed <jour de l'année>
  2. corpus du jour     → simulate_emails.py + predict.py
  3. journal RLS        → purge des alertes précédentes (idempotence) puis
                         alertes_siem.py (insert) et --verifier
  4. rapport d'audit   → generer_rapport.py

La PURGE (étape 3, admin) garantit l'idempotence : chaque cycle repart
d'un journal vide des alertes SOC → pas de doublons si le cycle est relancé.

Chaque étape est journalisée dans logs/cycle_<date>.log (on ne garde que
les N plus récents) et le code de sortie est propagé : un échec fait
échouer l'ensemble, donc la tâche du système.

USAGE (Windows — Task Scheduler, exécution quotidienne à 06:00) :
  python scripts/planificateur.py --creer-tache
USAGE (cron Linux) :
  0 6 * * *   cd /mon/projet && python scripts/planificateur.py --silencieux
"""

from __future__ import annotations

import argparse
import datetime as dt
import os
import subprocess
import sys

RACINE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PY = sys.executable

CHEMIN_LOG = os.path.join(RACINE, "logs")


def _artefacts_pret() -> bool:
    """Le cycle d'inférence suppose les modèles déjà appris (Phase 2)."""
    a = os.path.join(RACINE, "ai_modules", "anomaly_detection", "model",
                     "colonnes.json")
    b = os.path.join(RACINE, "email_security", "phishing_classifier",
                     "model.pkl")
    manquants = [os.path.relpath(p, RACINE) for p in (a, b)
                 if not os.path.exists(p)]
    if manquants:
        raise SystemExit("Modèles absents : apprenez d'abord la chaîne "
                         f"({' ; '.join(manquants)}), par ex. "
                         "python scripts/rejouer_demo.py")
    return True


def commandes_cycle(seed_jour: int) -> list[tuple[str, list[str]]]:
    """(Pure) Étapes du cycle, ordonnées, avec leur description."""
    a = os.path.join(RACINE, "ai_modules", "anomaly_detection")
    e = os.path.join(RACINE, "email_security")
    c = os.path.join(e, "phishing_classifier")
    b = os.path.join(RACINE, "database")
    r = os.path.join(RACINE, "rapport_ia")
    return [
        ("1. Lot d'accès frais (21 j, graine du jour)",
         [os.path.join(a, "detect_anomalies.py"), "--seed", str(seed_jour),
          "--sortie", os.path.join(a, "data", "anomalies_detectees.csv")]),
        ("2. Corpus courriel du jour",
         [os.path.join(e, "simulate_emails.py"), "--seed", str(seed_jour),
          "--output", os.path.join(e, "data", "emails_2026.csv")]),
        ("3. Verdicts du filtre sur le corpus",
         [os.path.join(c, "predict.py"), "--csv",
          os.path.join(e, "data", "emails_2026.csv"),
          "--sortie", os.path.join(e, "data", "verdicts.csv")]),
        ("4. Journal SIEM : purge des alertes précédentes (idempotence)",
         [os.path.join(b, "alertes_siem.py"), "--purge"]),
        ("5. Journal SIEM : écriture des alertes (append-only RLS)",
         [os.path.join(b, "alertes_siem.py")]),
        ("6. Journal SIEM : relecture observateur (contrôle)",
         [os.path.join(b, "alertes_siem.py"), "--verifier"]),
        ("6b. Journal SIEM : intégrité de la chaîne de hachage",
         [os.path.join(b, "alertes_siem.py"), "--verifier-hachage"]),
        ("7. Rapport d'audit quotidien",
         [os.path.join(r, "generer_rapport.py"), "--sortie",
          os.path.join(RACINE, "docs", "rapport_audit_2026.md")]),
    ]


def _lancer(libelle: str, args: list[str], log_f) -> None:
    """Exécute une étape, journalise sa sortie intégrale, propage l'échec."""
    print(f"\n▶  {libelle}")
    log_f.write(f"\n--- {libelle} ---\n")
    log_f.flush()
    resultat = subprocess.run([PY] + args, cwd=RACINE, capture_output=True,
                              encoding="utf-8", errors="replace")
    for longue in (resultat.stdout, resultat.stderr):
        if longue:
            imprimable = longue.strip()
            if imprimable:
                print(imprimable)
            log_f.write(imprimable + "\n")
    log_f.flush()
    if resultat.returncode != 0:
        log_f.write(f"[ÉCHEC code {resultat.returncode}]\n")
        log_f.flush()
        raise SystemExit(f"✗ Étape « {libelle} » en échec "
                         f"(code {resultat.returncode}) — cycle interrompu.")
    print(f"✓  {libelle}")
    log_f.write("[OK]\n")
    log_f.flush()


def purger_logs(dossier: str, retenir: int) -> None:
    """Ne garde que les `retenir` journaux les plus récents."""
    if retenir <= 0:
        return
    fichiers = sorted(f for f in os.listdir(dossier)
                      if f.startswith("cycle_") and f.endswith(".log"))
    for ancien in fichiers[:-retenir]:
        os.remove(os.path.join(dossier, ancien))


def creer_tache() -> None:
    """
    Windows : crée la tâche « Securisys-Demo-Cycle » quotidienne à 06:00.
    Commande de suppression : schtasks /Delete /TN "\\Securisys-Demo\\Cycle"
    """
    if os.name != "nt":
        print("Non-Windows : ajoutez la ligne cron suivante à votre crontab :\n"
              "  0 6 * * *   cd " + RACINE + " && " + PY +
              " " + os.path.abspath(__file__) + " --silencieux\n")
        return
    tr = f'\\"{PY}\\" \\"{os.path.abspath(__file__)}\\" --silencieux'
    cmd = ["schtasks", "/Create", "/TN", "\\Securisys-Demo\\Cycle",
           "/TR", tr, "/SC", "DAILY", "/ST", "06:00", "/F"]
    print("Enregistrement de la tâche Windows "
          "(Securisys-Demo\\Cycle, quotidien 06:00) ...")
    resultat = subprocess.run(cmd, capture_output=True, encoding="utf-8",
                              errors="replace")
    print(resultat.stdout if resultat.stdout else resultat.stderr)
    if resultat.returncode != 0:
        raise SystemExit("Échec de schtasks (retour "
                         f"{resultat.returncode}).")
    print("OK — prochaine exécution toutes les nuits à 06:00.")


def main() -> None:
    try:
        sys.stdout.reconfigure(encoding="utf-8")
        sys.stderr.reconfigure(encoding="utf-8")
    except (AttributeError, ValueError):
        pass
    args = _parser()
    if args.creer_tache:
        creer_tache()
        return

    _artefacts_pret()
    os.makedirs(CHEMIN_LOG, exist_ok=True)
    horodatage = dt.datetime.now().strftime("%Y%m%d_%H%M%S")
    nom = os.path.join(CHEMIN_LOG, f"cycle_{horodatage}.log")
    seed_jour = args.seed if args.seed is not None else (
        dt.date.today().timetuple().tm_yday)

    if not args.silencieux:
        print("=== CYCLE SIEM QUOTIDIEN ===" +
              f" (jour de l'année : {seed_jour})")

    with open(nom, "w", encoding="utf-8") as log_f:
        log_f.write(f"Cycle démarré le {dt.datetime.now():%Y-%m-%d %H:%M:%S}"
                    f" — graine {seed_jour}\n")
        for libelle, commande in commandes_cycle(seed_jour):
            _lancer(libelle, commande, log_f)
        log_f.write("Cycle terminé sans échec.\n")

    purger_logs(CHEMIN_LOG, args.retenir)
    if not args.silencieux:
        print(f"\n=== CYCLE JOURNALISÉ DANS {nom} ===")


def _parser() -> argparse.Namespace:
    p = argparse.ArgumentParser(description=__doc__.splitlines()[2])
    p.add_argument("--silencieux", action="store_true",
                   help="Mode silencieux (pour une tâche planifiée).")
    p.add_argument("--seed", type=int, default=None,
                   help="Graine du lot (défaut : jour de l'année).")
    p.add_argument("--retenir", type=int, default=14,
                   help="Nombre de journaux conservés (défaut : 14).")
    p.add_argument("--creer-tache", action="store_true",
                   help="Crée la tâche Windows quotidienne 06:00.")
    return p.parse_args()


if __name__ == "__main__":
    main()