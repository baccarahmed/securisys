#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
rejouer_demo.py — Rejeu complet de la démonstration en une commande
====================================================================
Plateforme de sécurisation d'entreprise — Prototype
Phase 3, étape « tests + rejeu ».

Objectif : rejouer la CHAÎNE ENTIÈRE depuis des données vierges, dans
l'ordre exact du livrable, en vérifiant le code de retour de chaque
étape. Équivalent Windows du Makefile (targets identiques) : pas besoin
de GNU make, un seul interpréteur Python.

FONCTIONNEMENT :
 1. Données + modèle de détection (aucune base requise) ;
 2. Corpus et classifieur anti-phishing (aucune base requise) ;
 3. Rapport d'audit (NLG par règles) ;
 4. [--avec-bd] Base PostgreSQL : seed + alimentation du journal
    append-only (RLS) par les alertes, puis contrôle de lecture SIEM.

USAGE :
  python scripts/rejouer_demo.py                # sans base
  python scripts/rejouer_demo.py --avec-bd      # avec PostgreSQL (Docker)
  python scripts/rejouer_demo.py --tests        # + suite pytest
"""

from __future__ import annotations

import argparse
import os
import subprocess
import sys

RACINE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PY = sys.executable


def _proc(module_libelle: str, args: list[str], cwd: str) -> int:
    """Lance `python chemin args` et propage l'échec en exception."""
    print(f"\n▶  {module_libelle}")
    retour = subprocess.run([PY] + args, cwd=cwd, encoding="utf-8")
    if retour.returncode != 0:
        raise SystemExit(f"✗ ÉTAIT {module_libelle} en échec "
                         f"(code {retour.returncode}) — démonstration interrompue.")
    print(f"✓  {module_libelle}")
    return 0


def etape_detection() -> None:
    d = os.path.join(RACINE, "ai_modules", "anomaly_detection")
    _proc("1. Simulation des logs d'accès (90 j, 18 anomalies)",
          [os.path.join(d, "simulate_db_logs.py"), "--output",
           os.path.join(d, "data", "logs_acces_db.csv")], d)
    _proc("2. Apprentissage Isolation Forest + playbook SIEM (fenêtre saine)",
          [os.path.join(d, "train_isolation_forest.py"),
           "--data", os.path.join(d, "data", "logs_acces_db.csv")], d)
    _proc("3. Détection sur un lot frais inédit (21 j, graine 777)",
          [os.path.join(d, "detect_anomalies.py"), "--seed", "777",
           "--sortie", os.path.join(d, "data", "anomalies_detectees.csv")], d)


def etape_anti_phishing() -> None:
    e = os.path.join(RACINE, "email_security")
    c = os.path.join(e, "phishing_classifier")
    _proc("4. Simulation du corpus courriel (420/180)",
          [os.path.join(e, "simulate_emails.py"), "--seed", "42",
           "--output", os.path.join(e, "data", "emails_2026.csv")], e)
    _proc("5. Entraînement TF-IDF + régression logistique",
          [os.path.join(c, "train_model.py")], c)
    _proc("6. Classification du corpus avec verdicts explicables",
          [os.path.join(c, "predict.py"), "--csv",
           os.path.join(e, "data", "emails_2026.csv"),
           "--sortie", os.path.join(e, "data", "verdicts.csv")], c)


def etape_base() -> None:
    b = os.path.join(RACINE, "database")
    _proc("7. Postgres vif : purge + seed (schema, RLS, données)",
          [os.path.join(b, "seed_data.py"), "--reset"], b)
    _proc("8. Journal SIEM : insertion des alertes (append-only RLS)",
          [os.path.join(b, "alertes_siem.py")], b)
    _proc("9. Contrôle SIEM : relecture observateur vs éditeur (RLS)",
          [os.path.join(b, "alertes_siem.py"), "--verifier"], b)


def etape_bilan() -> None:
    r = os.path.join(RACINE, "rapport_ia")
    _proc("10. Rapport d'audit (résumé IA — NLG par règles)",
          [os.path.join(r, "generer_rapport.py"), "--sortie",
           os.path.join(RACINE, "docs", "rapport_audit_2026.md")], r)


def main() -> None:
    try:
        sys.stdout.reconfigure(encoding="utf-8")
    except (AttributeError, ValueError):
        pass
    args = _parser()
    print("=== REJEU COMPLET SECURISYS-DEMO ===")
    etape_detection()
    etape_anti_phishing()
    etape_bilan()
    if args.avec_bd:
        etape_base()
    if args.tests:
        _proc("11. Suite de non-régression pytest",
              ["-m", "pytest"], RACINE)
    print("\n=== DÉMONSTRATION REJOUÉE EN INTÉGRALITÉ ===")


def _parser() -> argparse.Namespace:
    p = argparse.ArgumentParser(description=__doc__.splitlines()[2])
    p.add_argument("--avec-bd", action="store_true",
                   help="Rejouer aussi la partie base PostgreSQL (Docker).")
    p.add_argument("--tests", action="store_true",
                   help="Lancer la suite pytest en fin de chaîne.")
    return p.parse_args()


if __name__ == "__main__":
    main()