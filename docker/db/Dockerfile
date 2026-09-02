# =====================================================================
# Dockerfile — Conteneur PostgreSQL avec TLS de DÉMONSTRATION
# ---------------------------------------------------------------------
# Étend l'image officielle postgres:17-alpine.
# AUCUNE clé privée n'est embarquée dans l'image : la mini-PKI de démo
# vit dans ./docker/tls (générée par docker/gen_certs.sh) et est montée
# en volume au démarrage (docker-compose.yml). Les clés sont ignorées
# par .gitignore → rien de sensible n'est versionné.
#
# Le point d'entrée postgres est préservé : c'est docker-compose qui
# monte les certificats et injecte le paramètre ssl=on.
# =====================================================================

FROM postgres:17-alpine