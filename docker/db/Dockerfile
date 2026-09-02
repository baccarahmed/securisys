# =====================================================================
# Dockerfile — Conteneur PostgreSQL avec TLS de DÉMONSTRATION
# ---------------------------------------------------------------------
# Étend l'image officielle postgres:17-alpine en y intégrant la mini-PKI
# de démonstration générée par docker/gen_certs.sh (docker/tls/*).
#
# SÉCURITÉ : les clés privées (ca.key, server.key) ne sont JAMAIS
# versionnées — docker/tls/*.key est exclu par .gitignore. Elles ne
# vivent que localement (host) pour générer l'image, puis dans l'image
# de démo, jamais dans un dépôt. En production, montez vos propres
# certificats via un secret/volume (jamais dans l'image).
#
# Construction :  bash docker/gen_certs.sh && docker compose up -d --build db
# =====================================================================

FROM postgres:17-alpine

COPY tls/ca.crt     /etc/postgresql/tls/ca.crt
COPY tls/server.crt /etc/postgresql/tls/server.crt
COPY tls/server.key /etc/postgresql/tls/server.key

# PostgreSQL refuse une clé privée lisible par d'autres que son utilisateur.
RUN chown -R postgres:postgres /etc/postgresql/tls \
 && chmod 700 /etc/postgresql/tls \
 && chmod 600 /etc/postgresql/tls/server.key \
 && chmod 644 /etc/postgresql/tls/ca.crt /etc/postgresql/tls/server.crt