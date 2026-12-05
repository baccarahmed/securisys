#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
test_integration.py — Tests d'intégration PostgreSQL + RLS
============================================================

Ces tests nécessitent une base de données PostgreSQL démarrée (Docker)
avec le schéma et le contrôle d'accès appliqués.

Ils sont marqués avec le marqueur pytest ``integration`` et ne
s'exécutent que si une base est disponible.

USAGE :
    python -m pytest -m integration
"""

from __future__ import annotations

import os
import sys

import pytest

pytestmark = pytest.mark.integration

# Garantir la racine du projet sur sys.path
_RACINE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if str(_RACINE) not in sys.path:
    sys.path.insert(0, str(_RACINE))


@pytest.fixture(scope="module")
def cfg():
    """Configuration de connexion depuis securisys.db_config."""
    from securisys.db_config import configuration
    return configuration()


def _connexion(role: str, cfg: dict):
    from securisys.db_config import _connexion, _mot_de_passe_role
    return _connexion(role, _mot_de_passe_role(role), cfg)


# ------------------------------------------------------------------
# 1. RLS : un lecteur ne voit que ses lignes / département
# ------------------------------------------------------------------
def test_rls_lecteur_voit_propre_departement(cfg):
    """app_lecteur (id=2, Thomas Lefevre, FINANCES) ne voit que FINANCES."""
    conn = _connexion("app_lecteur", cfg)
    try:
        with conn, conn.cursor() as cur:
            cur.execute("SELECT set_config('app.utilisateur_id', '2', TRUE)")
            cur.execute("SELECT set_config('app.departement', 'FINANCES', TRUE)")
            cur.execute(
                "SELECT departement FROM users WHERE id = 2"
            )
            dept = cur.fetchone()[0]
            assert dept == "FINANCES"

            # Le lecteur doit voir les utilisateurs de son département
            cur.execute("SELECT count(*) FROM users WHERE departement = 'FINANCES'")
            nb_finances = cur.fetchone()[0]
            assert nb_finances >= 1
    finally:
        conn.close()


def test_rls_lecteur_ne_voit_pas_autre_departement(cfg):
    """app_lecteur (FINANCES) ne doit pas voir les utilisateurs RH."""
    conn = _connexion("app_lecteur", cfg)
    try:
        with conn, conn.cursor() as cur:
            cur.execute("SELECT set_config('app.utilisateur_id', '2', TRUE)")
            cur.execute("SELECT set_config('app.departement', 'FINANCES', TRUE)")
            cur.execute(
                "SELECT count(*) FROM users WHERE departement = 'RH'"
            )
            nb_rh = cur.fetchone()[0]
            # Avec RLS, un lecteur FINANCES ne voit pas les lignes RH
            assert nb_rh == 0
    finally:
        conn.close()


# ------------------------------------------------------------------
# 2. RLS : l'éditeur écrit le journal mais ne le relit pas
# ------------------------------------------------------------------
def test_rls_editeur_ne_relit_pas_journal(cfg):
    """app_editeur INSERT sur security_events mais SELECT renvoie 0 ligne."""
    conn = _connexion("app_editeur", cfg)
    try:
        with conn, conn.cursor() as cur:
            cur.execute("SELECT set_config('app.utilisateur_id', NULL, TRUE)")
            cur.execute("SELECT set_config('app.departement', NULL, TRUE)")
            # L'éditeur ne peut pas lire le journal (aucune politique SELECT)
            cur.execute("SELECT count(*) FROM security_events")
            nb = cur.fetchone()[0]
            assert nb == 0, "L'éditeur ne doit pas relire le journal (append-only)"
    finally:
        conn.close()


def test_rls_observateur_lit_journal(cfg):
    """app_observateur peut lire security_events."""
    conn = _connexion("app_observateur", cfg)
    try:
        with conn, conn.cursor() as cur:
            cur.execute("SELECT count(*) FROM security_events")
            nb = cur.fetchone()[0]
            assert isinstance(nb, int)  # lecture autorisée
    finally:
        conn.close()


# ------------------------------------------------------------------
# 3. Intégrité de la chaîne de hachage
# ------------------------------------------------------------------
def test_integrite_hachage_chaine(cfg):
    """La chaîne SHA-256 des security_events est valide."""
    from alertes_siem import verifier_hachage, PREMIER_PRECEDENT
    import psycopg2

    conn = _connexion("app_observateur", cfg)
    try:
        with conn, conn.cursor() as cur:
            cur.execute(
                "SELECT horodatage, type_evenement, utilisateur_id, "
                "       description, gravite, hash_sha256, id "
                "FROM security_events "
                "ORDER BY horodatage, id"
            )
            lignes = cur.fetchall()
    finally:
        conn.close()

    import hashlib
    import datetime as _dt

    def normaliser_ts(horodatage):
        if isinstance(horodatage, _dt.datetime):
            d = horodatage
        else:
            d = horodatage.to_pydatetime()
        if d.tzinfo is None:
            d = d.replace(tzinfo=_dt.timezone.utc)
        else:
            d = d.astimezone(_dt.timezone.utc)
        return d.isoformat()

    def empreinte(precedent, horodatage, description, gravite, utilisateur_id, type_evenement):
        bloc = "|".join([
            precedent,
            normaliser_ts(horodatage),
            type_evenement,
            str(utilisateur_id or ""),
            str(gravite),
            description,
        ])
        return hashlib.sha256(bloc.encode("utf-8")).hexdigest()

    precedent = PREMIER_PRECEDENT
    ruptures = []
    for l in lignes:
        (horodatage, typ, uid, description, gravite, stocke, identifiant) = l
        recalcul = empreinte(precedent, horodatage, description, gravite, uid, typ)
        if not stocke or stocke != recalcul:
            ruptures.append(identifiant)
        precedent = stocke or recalcul

    assert not ruptures, f"Ruptures de chaîne détectées : {ruptures[:5]}"


# ------------------------------------------------------------------
# 4. Seed : les données fictives sont présentes
# ------------------------------------------------------------------
def test_seed_donnees_presentes(cfg):
    """Les 4 tables contiennent des données après seed."""
    conn = _connexion("app_admin", cfg)
    try:
        with conn, conn.cursor() as cur:
            for table in ("users", "financial_transactions", "sensitive_documents", "security_events"):
                cur.execute(f"SELECT count(*) FROM {table}")
                nb = cur.fetchone()[0]
                assert nb > 0, f"La table {table} est vide"
    finally:
        conn.close()


# ------------------------------------------------------------------
# 5. Aucun mot de passe par défaut en dur dans le code source
# ------------------------------------------------------------------
def test_mot_de_passe_pas_en_dur():
    """Aucun mot de passe 'mdp_*_demo' n'apparaît dans les fichiers .py du projet."""
    interdits = {"mdp_admin_demo", "mdp_editeur_demo", "mdp_lecteur_demo", "mdp_observateur_demo"}
    racines = ["api", "auth", "ai_modules", "database", "dashboard", "email_security",
               "gmail_security_module", "rapport_ia", "scripts", "securisys", "tests"]
    fichiers = []
    for racine in racines:
        for dirpath, _, filenames in os.walk(os.path.join(_RACINE, racine)):
            for f in filenames:
                if f.endswith(".py"):
                    fichiers.append(os.path.join(dirpath, f))
    fichiers.append(os.path.join(_RACINE, "agrégateur.py"))
    fichiers.append(os.path.join(_RACINE, "extractors.py"))
    fichiers.append(os.path.join(_RACINE, "reputation.py"))
    fichiers.append(os.path.join(_RACINE, "safe_browsing_v5.py"))
    fichiers.append(os.path.join(_RACINE, "virustotal_checker.py"))
    fichiers.append(os.path.join(_RACINE, "config_secrets.py"))

    for chemin in fichiers:
        try:
            with open(chemin, encoding="utf-8") as f:
                contenu = f.read()
        except Exception:
            continue
        for mot in interdits:
            assert mot not in contenu, f"Mot de passe démo trouvé dans {chemin}: {mot}"
