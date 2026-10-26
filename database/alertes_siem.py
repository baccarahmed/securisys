#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
alertes_siem.py — Alimentation du journal « security_events » (RLS)
===================================================================
Plateforme de sécurisation d'entreprise — Prototype
Phase 3, étape « stockage des alertes ».

Fermeture de la boucle : les alertes issues de la détection (Phase 2,
data/anomalies_detectees.csv) partent dans le journal d'audit
append-only de PostgreSQL (Phase 1, table security_events + RLS). C'est
l'usage concret du SIEM : le détecteur écrit SON signal, la base le
conserve, l'observateur le relit.

RÔLES TOUCHÉS (moindre privilège — cf. database/access_control.sql) :
  - INSERT  : app_editeur, via la politique pol_evt_insert (WITH CHECK TRUE) ;
  - relecture : app_observateur, via pol_evt_sel_observateur ;
  - app_editeur ne PEUT PAS relire ce qu'il écrit (aucune politique SELECT)
    → mise en évidence du caractère append-only.

POINT RLS DÉLICAT (doc.) : un INSERT avec « RETURNING » imposerait à
PostgreSQL de rendre la ligne renvoyée VISIBLE (la politique SELECT
s'applique aussi au RETURNING) → erreur. Les INSERT se font donc SANS
RETURNING. C'est exactement la contrainte découverte en Phase 1.

USAGE :
  python alertes_siem.py                       # insère les alertes
  python alertes_siem.py --donnees mon.csv     # autre lot détecté
  python alertes_siem.py --verifier            # contrôle observateur
"""

from __future__ import annotations

import argparse
import hashlib
import os
import sys

import pandas as pd

try:
    import psycopg2
except ImportError:                      # pragma: no cover - environnement
    psycopg2 = None

RACINE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CSV_DEFAUT = os.path.join(RACINE, "ai_modules", "anomaly_detection", "data",
                          "anomalies_detectees.csv")

# === Déport vers securisys.db_config (DRY) ===
# Les symboles suivants sont RÉEXPORTÉS depuis securisys.db_config
# uniquement pour assurer la compatibilité avec les modules qui font
# ``from alertes_siem import ...`` (ex: lecture_siem.py).
# Tout nouveau code DOIT importer securisys.db_config directement.
from securisys.db_config import (  # noqa: E402  (config partagée)
    CA_TLS,
    DEFAUTS,
    ENV_MAP,
    configuration,
    _connexion,
    _poser_contexte,
    _mot_de_passe_role,
)

TYPE_EVENEMENT = "ALERTE_ANOMALIE"
GRAVITE_MAX = 5

# Gravité par motif déclenché (1 = faible … 5 = critique) — référentiel
# de l'analyste, l'équivalent d'une « bascule » dans un vrai SIEM.
GRAVITE_MOTIF = {
    "catalogue_sensible": 5,    # joyau de la couronne, classification 4+/5
    "action_inattendue": 4,     # action jamais vue = comportement nouveau
    "ip_externe": 4,            # sortie hors plages internes
    "tentatives_multiples": 3,  # force brute en cours
    "volume_extreme": 3,        # export massif hors norme
}

# (Garde anti-défaut DÉSORMAIS centralisé dans securisys.db_config.
# Les références locales « _MDP_DEMO / _ENV_PAR_ROLE / _MDP_DEMO_PAR_ROLE »
# ont été retirées de ce fichier ; _mot_de_passe_role() fonctionne
# toujours par réexport depuis securisys.db_config.)


def charger_alertes(chemin: str) -> pd.DataFrame:
    """Lit le rapport de détection et ne garde que les événements signalés."""
    lot = pd.read_csv(chemin, encoding="utf-8")
    lot["horodatage"] = pd.to_datetime(lot["horodatage"])
    alertes = lot[lot["alerte_ensemble"] == 1].reset_index(drop=True)
    return alertes


def gravite(alertes: pd.DataFrame, index: int) -> int:
    """Gravité = maximum des motifs déclenchés (1 si aucun)."""
    niveau = 1
    for motif, g in GRAVITE_MOTIF.items():
        if f"motif_{motif}" in alertes.columns and bool(
                alertes.at[index, f"motif_{motif}"]):
            niveau = max(niveau, g)
    return min(niveau, GRAVITE_MAX)


def purger_journal(cfg: dict, type_evenement: str | None = None) -> int:
    """
    Purge les événements du journal (admin only).
    Utilisé par le planificateur pour garantir l'idempotence : chaque cycle
    commence avec un journal nettoyé des alertes précédentes.

    Par défaut ne purge que ALERTE_ANOMALIE (les données seed sont
    préservées). Passer type_evenement=None pour tout purger.

    :return: nombre de lignes supprimées.
    """
    conn = _connexion("app_admin", _mot_de_passe_role("app_admin"), cfg)
    try:
        with conn, conn.cursor() as cur:
            if type_evenement:
                cur.execute("DELETE FROM security_events "
                            "WHERE type_evenement = %s", [type_evenement])
            else:
                cur.execute("DELETE FROM security_events")
            nb = cur.rowcount
    finally:
        conn.close()
    label = type_evenement or "* (tout)"
    print(f"[Purge] {nb} événements supprimés (filtre : {label}).")
    return nb


def _normaliser_ts(horodatage) -> str:
    """
    (Pure) Canonicalise un timestamp en chaîne UTC stable, indépendamment
    de sa forme d'entrée (naif ou offset-aware) pour que l'empreinte
    coïncide entre l'insertion et la relecture.
    """
    import datetime as _dt
    if isinstance(horodatage, _dt.datetime):
        d = horodatage
    else:                     # pandas Timestamp / autre
        d = horodatage.to_pydatetime()
    if d.tzinfo is None:
        d = d.replace(tzinfo=_dt.timezone.utc)
    else:
        d = d.astimezone(_dt.timezone.utc)
    return d.isoformat()


def _empreinte(precedent: str, horodatage, description: str, gravite: int,
               utilisateur_id, type_evenement: str) -> str:
    """
    (Pure) Empreinte SHA-256 d'un événement CHAÎNÉ au précédent.

    Immuabilité : chaque ligne du journal porte un hash_sha256 =
    SHA256(précédent || horodatage(UTC) || type || utilisateur || gravite ||
    description). Toute modification rétroactive (même d'une seule ligne)
    invalide TOUS les hash suivants → l'auditeur (observateur) peut
    détecter une altération après coup.
    """
    bloc = "|".join([
        precedent,
        _normaliser_ts(horodatage),
        type_evenement,
        str(utilisateur_id or ""),
        str(gravite),
        description,
    ])
    return hashlib.sha256(bloc.encode("utf-8")).hexdigest()


# Chaîne de tête : constante arbitraire qui ancre la première ligne.
PREMIER_PRECEDENT = ("Securisys-Demo:ancre:debut:2026"
                     ":ne-pas-modifier-les-horodatages")


def inserer_alertes(chemin: str, cfg: dict, role: str = "app_editeur",
                    mot_de_passe: str | None = None) -> int:
    """
    Insère chaque alerte dans security_events (append-only, SANS RETURNING).
    Retourne le nombre de lignes écrites.

    Si ``mot_de_passe`` est omis, il est résolu par ``_mot_de_passe_role``
    (variable d'environnement > garde anti-mots-par-défaut).
    """
    alertes = charger_alertes(chemin)
    if not len(alertes):
        print("Aucune alerte (alerte_ensemble == 1) dans le fichier fourni.")
        return 0

    mdp = mot_de_passe if mot_de_passe is not None else _mot_de_passe_role(role)
    conn = _connexion(role, mdp, cfg)
    try:
        with conn, conn.cursor() as cur:
            cur.execute("SET LOCAL TIME ZONE 'UTC'")
            # Une seconde par alerte (RLS) : résolution souple de l'id.
            sql = ("INSERT INTO security_events "
                   "(horodatage, type_evenement, utilisateur_id, "
                   "description, gravite, hash_sha256) "
                   "VALUES (%s, %s, %s, %s, %s, %s)")
            precedent = PREMIER_PRECEDENT
            for i, _ in enumerate(alertes.iterrows()):
                ligne = alertes.iloc[i]
                utilisateur_id = None
                email = str(ligne.get("utilisateur", "")) or None
                departement = str(ligne.get("departement", "")) or None
                if email:
                    _poser_contexte(cur, None, departement)
                    cur.execute("SELECT id FROM users WHERE email = %s",
                                [email])
                    row = cur.fetchone()
                    utilisateur_id = row[0] if row else None
                _poser_contexte(cur, utilisateur_id, departement)
                description = ("[Détection SOC] "
                               + str(ligne.get("justification", "")))
                horodatage = ligne["horodatage"].to_pydatetime()
                empreinte = _empreinte(precedent, horodatage, description,
                                       gravite(alertes, i), utilisateur_id,
                                       TYPE_EVENEMENT)
                cur.execute(sql, (horodatage, TYPE_EVENEMENT,
                                  utilisateur_id, description[:4000],
                                  gravite(alertes, i), empreinte))
                precedent = empreinte
            nb = len(alertes)
    finally:
        conn.close()
    print(f"Journal alimenté : {nb} événements '{TYPE_EVENEMENT}' insérés "
          f"(rôle '{role}', chaîne de hachage immuable).")
    return nb


def verifier_siem(cfg: dict) -> None:
    """
    Contrôle de bout en bout du cycle RLS, en deux lectures :
      - app_observateur : n ligne(s) visibles (légitime) ;
      - app_editeur     : 0 ligne (append-only : jamais de relecture).
    """
    conn = _connexion(
        "app_observateur", _mot_de_passe_role("app_observateur"), cfg
    )
    try:
        with conn, conn.cursor() as cur:
            cur.execute("SELECT count(*) FROM security_events "
                        "WHERE type_evenement = %s", [TYPE_EVENEMENT])
            vue_obs = cur.fetchone()[0]
    finally:
        conn.close()

    conn = _connexion(
        "app_editeur", _mot_de_passe_role("app_editeur"), cfg
    )
    try:
        with conn, conn.cursor() as cur:
            _poser_contexte(cur, None, None)
            cur.execute("SELECT count(*) FROM security_events")
            vue_editeur = cur.fetchone()[0]
    finally:
        conn.close()

    print(f"[SIEM] app_observateur lit {vue_obs} événements "
          f"'{TYPE_EVENEMENT}'.")
    print(f"[SIEM] app_editeur (celui qui a écrit) lit {vue_editeur} — "
          u"append-only confirmé.")
    assert vue_editeur == 0, "RLS : l'écrivain ne doit jamais relire"


def verifier_hachage(cfg: dict, type_evenement: str = TYPE_EVENEMENT,
                     silencieux: bool = False) -> bool:
    """
    Rejoue la chaîne de hachage immuable côté observateur et signale
    toute altération détectée après coup. Retourne True si intègre.
    """
    conn = _connexion(
        "app_observateur", _mot_de_passe_role("app_observateur"), cfg
    )
    try:
        with conn, conn.cursor() as cur:
            cur.execute(
                "SELECT horodatage, type_evenement, utilisateur_id, "
                "       description, gravite, hash_sha256, id "
                "FROM security_events WHERE type_evenement = %s "
                "ORDER BY horodatage, id", [type_evenement])
            lignes = cur.fetchall()
    finally:
        conn.close()

    precedent = PREMIER_PRECEDENT
    ruputs: list[int] = []
    for l in lignes:
        (horodatage, typ, uid, description, gravite, stocke, identifiant) = l
        recalcul = _empreinte(precedent, horodatage, description, gravite,
                              uid, typ or type_evenement)
        if not stocke or stocke != recalcul:
            ruputs.append(identifiant)
        precedent = stocke or recalcul   # chaîne continue côté observateur
    if not silencieux:
        if ruputs:
            print(f"[Intégrité] RUPTURES de chaîne détectées : "
                  f"{len(ruputs)} (ids {ruputs[:5]}…) — journal ALTÉRÉ.")
        else:
            print(f"[Intégrité] {len(lignes)} événements vérifiés, chaîne "
                  "de hachage INTÈGRE.")
    return not ruputs


def main() -> None:
    try:
        sys.stdout.reconfigure(encoding="utf-8")
        sys.stderr.reconfigure(encoding="utf-8")
    except (AttributeError, ValueError):
        pass
    args = _parser()
    cfg = configuration()
    try:
        if args.verifier:
            verifier_siem(cfg)
        elif args.verifier_hachage:
            if not verifier_hachage(cfg):
                raise SystemExit("ALTÉRATION du journal détectée (échec "
                                 "de la vérification d'intégrité).")
        elif args.purge:
            purger_journal(cfg, None if args.purge_tout else TYPE_EVENEMENT)
        else:
            inserer_alertes(args.donnees, cfg)
    except psycopg2.OperationalError as exc:
        raise SystemExit(f"Base injoignable ({exc}). Vérifiez que le "
                         f"conteneur tourne (docker compose up -d) et "
                         f"l'état du seed (seed_data.py --reset).")


def _parser() -> argparse.Namespace:
    p = argparse.ArgumentParser(description=__doc__.splitlines()[2])
    p.add_argument("--donnees", default=CSV_DEFAUT,
                   help="Rapport de détection (défaut : data/anomalies_detectees.csv).")
    p.add_argument("--verifier", action="store_true",
                   help="Mode contrôle : relecture observateur vs éditeur.")
    p.add_argument("--verifier-hachage", action="store_true",
                   help="Vérifie l'intégrité de la chaîne de hachage immuable.")
    p.add_argument("--purge", action="store_true",
                   help="Purge le journal (ALERTE_ANOMALIE par défaut) — admin only.")
    p.add_argument("--purge-tout", action="store_true",
                   help="Avec --purge : efface TOUTES les lignes du journal.")
    return p.parse_args()


if __name__ == "__main__":
    main()