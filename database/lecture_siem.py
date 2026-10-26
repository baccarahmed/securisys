#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
lecture_siem.py — Relecture du journal « security_events » (RLS)
=================================================================
Plateforme de sécurisation d'entreprise — Prototype
Piste d'évolution 1 : boucler la boucle SIEM dans l'autre sens.

Après « alertes_siem.py » (l'éditeur ÉCRIT le signal), ce module fait la
lecture que ferait un analyste SOC — confiée au rôle de MOINDRE PRIVILÈGE
« app_observateur », jamais à l'écrivain. C'est le pendant exact de la
politique RLS Phase 1 : l'écrivain ne relit pas, l'observateur lit.

Le module est volontairement indépendant de la détection : il ne connaît
que la table et les deux requêtes qu'il expose.

USAGE :
  python lecture_siem.py                  # 20 derniers événements du journal
  python lecture_siem.py --limite 50      # un historique plus large
  python lecture_siem.py --type ALERTE_ANOMALIE
  python lecture_siem.py --comptes        # distribution type × gravité
  python lecture_siem.py --toutes         # événements de tous types
"""

from __future__ import annotations

import argparse
import os
import sys

import pandas as pd

try:
    import psycopg2
except ImportError:                      # pragma: no cover - environnement
    psycopg2 = None

# NOTE : l'ancienne importation ``from alertes_siem import _connexion,
# configuration`` reste rétro-compatible (réexports préservés). On
# importe maintenant directement depuis securisys.db_config — source de
# vérité unique pour la config PostgreSQL.
from securisys.db_config import (  # noqa: E402
    _connexion,
    _mot_de_passe_role,
    configuration,
)

TYPE_PAR_DEFAUT = "ALERTE_ANOMALIE"


def sql_journal(type_evenement: str | None, limite: int) -> tuple[str, list]:
    """
    (Pure) Requête de lecture du journal. AUCUNE jointure sur « users » :
    la politique RLS de Phase 1 refuse la table aux observateurs (moindre
    privilège) — un LEFT JOIN ferait échouer toute la lecture. Les emails
    sont enrichis au mieux côté Python (jamais bloquant).
    """
    sql = ("SELECT s.horodatage, s.type_evenement, s.gravite, "
           "       s.utilisateur_id, s.description "
           "FROM security_events s")
    params: list = []
    if type_evenement:
        sql += " WHERE s.type_evenement = %s"
        params.append(type_evenement)
    sql += " ORDER BY s.horodatage DESC LIMIT %s"
    params.append(limite)
    return sql, params


def sql_comptes() -> str:
    """:return: la requête d'agrégation type × gravité (pure, sans params)."""
    return ("SELECT type_evenement, gravite, COUNT(*) AS nombre "
            "FROM security_events GROUP BY type_evenement, gravite "
            "ORDER BY type_evenement, gravite")


def interroger_journal(cfg: dict, type_evenement: str | None = TYPE_PAR_DEFAUT,
                       limite: int = 20) -> pd.DataFrame:
    """Exécute sql_journal en tant qu'app_observateur (lecture seule)."""
    conn = _connexion(
        "app_observateur", _mot_de_passe_role("app_observateur"), cfg
    )
    sql, params = sql_journal(type_evenement, limite)
    try:
        with conn.cursor() as cur:
            cur.execute(sql, params)
            colonnes = [d[0] for d in cur.description]
            lignes = cur.fetchall()
    finally:
        conn.close()
    if not lignes:
        return pd.DataFrame(columns=colonnes + ["utilisateur"])
    journal = pd.DataFrame(lignes, columns=colonnes)
    identites = _emails_best_effort(cfg)
    journal["utilisateur"] = journal["utilisateur_id"].map(identites)
    return journal


def _emails_best_effort(cfg: dict) -> dict:
    """
    (Best-effort, jamais bloquant) Traduction id → email des utilisateurs.
    L'observateur n'a AUCUNE politique SELECT sur « users » (Phase 1) :
    cette lecture échoue pour lui par conception → on rend alors la table
    d'identités vide et la colonne « utilisateur » reste nulle.
    """
    try:
        conn = _connexion(
            "app_observateur", _mot_de_passe_role("app_observateur"), cfg
        )
        try:
            with conn.cursor() as cur:
                cur.execute("SELECT id, email FROM users")
                return {row[0]: row[1] for row in cur.fetchall()}
        finally:
            conn.close()
    except Exception:
        return {}


def comptes(cfg: dict) -> pd.DataFrame:
    """Exécute sql_comptes en tant qu'app_observateur."""
    conn = _connexion(
        "app_observateur", _mot_de_passe_role("app_observateur"), cfg
    )
    try:
        with conn.cursor() as cur:
            cur.execute(sql_comptes())
            return pd.DataFrame(cur.fetchall(),
                                columns=["type_evenement", "gravite",
                                         "nombre"])
    finally:
        conn.close()


def _afficher(journal: pd.DataFrame) -> None:
    if not len(journal):
        print("Journal vide pour ce filtre.")
        return
    pere = journal.copy()
    pere["horodatage"] = pd.to_datetime(pere["horodatage"])
    for _, l in pere.iterrows():
        acteur = l.get("utilisateur")
        if acteur is None or (isinstance(acteur, float) and pd.isna(acteur)):
            acteur = "—" if pd.isna(l["utilisateur_id"]) else l["utilisateur_id"]
        gravite = int(l["gravite"] or 0)
        ligne = (f"{l['horodatage']:%d/%m %H:%M}  "
                 f"[{l['type_evenement']}] g{gravite} "
                 f"{acteur}")
        print(ligne)
        if l["description"]:
            print("      " + str(l["description"])[:180])
    print(f"  → {len(journal)} événement(s) affichés.")


def main() -> None:
    try:
        sys.stdout.reconfigure(encoding="utf-8")
        sys.stderr.reconfigure(encoding="utf-8")
    except (AttributeError, ValueError):
        pass
    args = _parser()
    cfg = configuration()
    try:
        if args.comptes:
            dist = comptes(cfg)
            print("Distribution du journal (type × gravité) :")
            print(dist.to_string(index=False))
            return
        type_filtre = None if args.toutes else (
            args.type or TYPE_PAR_DEFAUT)
        _afficher(interroger_journal(cfg, type_filtre, args.limite))
    except psycopg2.OperationalError as exc:
        raise SystemExit(f"Base injoignable ({exc}). Vérifiez que le "
                         f"conteneur tourne (docker compose up -d) et "
                         f"l'état du seed (seed_data.py --reset).")


def _parser() -> argparse.Namespace:
    p = argparse.ArgumentParser(description=__doc__.splitlines()[2])
    p.add_argument("--type", default=None,
                   help=f"Filtre de type (défaut : {TYPE_PAR_DEFAUT}).")
    p.add_argument("--toutes", action="store_true",
                   help="Ne filtre sur aucun type.")
    p.add_argument("--limite", type=int, default=20,
                   help="Nombre maximum d'événements (défaut : 20).")
    p.add_argument("--comptes", action="store_true",
                   help="Distribution agrégée type × gravité.")
    return p.parse_args()


if __name__ == "__main__":
    main()