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

CA_TLS = os.path.join(RACINE, "docker", "tls", "ca.crt")

DEFAUTS = {
    "host": "localhost",
    "port": 55432,
    "dbname": "securisys_demo",
}
ENV_MAP = {
    "host": "SECURISYS_DB_HOST",
    "port": "SECURISYS_DB_PORT",
    "dbname": "SECURISYS_DB_NAME",
}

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


def configuration() -> dict:
    """Priorité : environnement (variables SECURISYS_DB_*) > défauts.

    sslmode et sslrootcert ne sont pas surchargés par variable d'env
    dans la version démo : ils pointent toujours vers la mini-PKI locale
    (docker/tls/ca.crt) avec le mode le plus sûr (verify-full).
    """
    cfg = dict(DEFAUTS)
    for cle in cfg:
        if os.environ.get(ENV_MAP[cle]):
            cfg[cle] = os.environ[ENV_MAP[cle]]
    cfg["port"] = int(cfg["port"])
    cfg["sslmode"] = os.environ.get("SECURISYS_DB_SSLMODE", "verify-full")
    cfg["sslrootcert"] = os.environ.get("SECURISYS_DB_SSLROOTCERT", CA_TLS)
    return cfg


def _connexion(role: str, mot_de_passe: str, cfg: dict):
    if psycopg2 is None:
        raise SystemExit("Module 'psycopg2' manquant — installez-le : "
                         "pip install psycopg2-binary")
    d = dict(cfg)
    d.update({"user": role, "password": mot_de_passe, "connect_timeout": 5})
    return psycopg2.connect(**d)


def _poser_contexte(cursor, utilisateur_id: str | int | None,
                    departement: str | None) -> None:
    """Pose les variables de session qui pilotent les politiques RLS.
    set_config ne prend que du texte → conversion systématique."""
    uid = str(utilisateur_id) if utilisateur_id is not None else ""
    cursor.execute("SELECT set_config('app.utilisateur_id', %s, TRUE)", [uid])
    cursor.execute("SELECT set_config('app.departement', %s, TRUE)",
                   [departement or ""])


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
    conn = _connexion("app_admin", "mdp_admin_demo", cfg)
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
                    mot_de_passe: str = "mdp_editeur_demo") -> int:
    """
    Insère chaque alerte dans security_events (append-only, SANS RETURNING).
    Retourne le nombre de lignes écrites.
    """
    alertes = charger_alertes(chemin)
    if not len(alertes):
        print("Aucune alerte (alerte_ensemble == 1) dans le fichier fourni.")
        return 0

    conn = _connexion(role, mot_de_passe, cfg)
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
    conn = _connexion("app_observateur", "mdp_observateur_demo", cfg)
    try:
        with conn, conn.cursor() as cur:
            cur.execute("SELECT count(*) FROM security_events "
                        "WHERE type_evenement = %s", [TYPE_EVENEMENT])
            vue_obs = cur.fetchone()[0]
    finally:
        conn.close()

    conn = _connexion("app_editeur", "mdp_editeur_demo", cfg)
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
    conn = _connexion("app_observateur", "mdp_observateur_demo", cfg)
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