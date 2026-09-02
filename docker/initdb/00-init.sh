#!/bin/sh
# =====================================================================
# 00-init.sh — Initialisation automatique de la base (docker-entrypoint)
# ---------------------------------------------------------------------
# Exécuté UNE SEULE FOIS au premier démarrage du conteneur PostgreSQL.
# Applique les scripts dans un ordre imposé (alphabetique sinon) :
#   1. schema.sql          -> création des tables
#   2. access_control.sql  -> rôles, privilèges, politiques RLS
#
# Les scripts source sont montés en lecture seule depuis ./database.
# =====================================================================

set -e

echo "==> [1/2] Application de database/schema.sql"
psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" -f /db-scripts/schema.sql

echo "==> [2/2] Application de database/access_control.sql"
psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" -f /db-scripts/access_control.sql

echo "==> Initialisation de la base « $POSTGRES_DB » terminée."