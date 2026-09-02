#!/usr/bin/env bash
# =====================================================================
# gen_certs.sh — Génération d'une mini-PKI de DÉMONSTRATION pour la BD
# ---------------------------------------------------------------------
# Produit dans docker/tls/ :
#   ca.crt     clé publique de l'autorité de certification (démo)
#   ca.key     clé privée de la CA (démo, à garder confidentielle)
#   server.crt certificat du serveur PostgreSQL (signé par la CA)
#   server.key clé privée du serveur (jamais exportée en dehors du serveur)
#
# ATTENTION : ces certificats sont destinés UNIQUEMENT au prototype.
# Ne jamais les réutiliser en production (les clés privées sont locales
# à la machine de démonstration).
#
# Usage :  bash docker/gen_certs.sh
# =====================================================================

set -euo pipefail

# --- Corrections d'environnement (Windows/MSYS) ----------------------
# 1) Empêche Git Bash de convertir les chemins POSIX commençant par '/'
#    (sinon "-subj /CN=..." devient "C:/Program Files/Git/CN=...").
export MSYS_NO_PATHCONV=1
# 2) Certaines installations mélangent OPENSSL_CONF ; on évite un chemin
#    mort et on laisse openssl utiliser sa configuration par défaut.
if [ -n "${OPENSSL_CONF:-}" ] && [ ! -f "$OPENSSL_CONF" ]; then
    unset OPENSSL_CONF
fi

REPERTOIRE="$(cd "$(dirname "$0")" && mkdir -p tls && cd tls && pwd)"

# Travail dans le répertoire cible avec des chemins RELATIFS : évite les
# conversions de chemins POSIX/Windows entre le shell (MSYS) et l'exécutable
# openssl natif (PATHs MSYS '/c/...' invalides pour un binaire Windows).
cd "$REPERTOIRE"

echo "==> Génération de la CA (clé + certificat) ..."
openssl req -x509 -newkey rsa:2048 -nodes \
    -days 3650 \
    -keyout ca.key \
    -out    ca.crt \
    -subj   "/CN=Securisys Demo CA" \
    -addext "basicConstraints=critical,CA:TRUE" \
    -addext "keyUsage=critical,keyCertSign,cRLSign" \
    2>/dev/null

echo "==> Génération de la clé du serveur PostgreSQL + CSR ..."
openssl req -newkey rsa:2048 -nodes \
    -keyout server.key \
    -out    server.csr \
    -subj   "/CN=localhost" \
    2>/dev/null

echo "==> Signature du certificat serveur par la CA (avec SAN) ..."
# Le fichier d'extensions est écrit sur disque : le remplacement de
# processus <(...) fournit un chemin MSYS (/dev/fd/N) illisible par
# l'exécutable openssl natif sous Windows.
printf "subjectAltName=DNS:localhost,IP:127.0.0.1\nextendedKeyUsage=serverAuth\n" > extensions.cnf

openssl x509 -req \
    -in  server.csr \
    -CA  ca.crt \
    -CAkey ca.key \
    -CAcreateserial \
    -out server.crt \
    -days 3650 \
    -sha256 \
    -extfile extensions.cnf \
    2>/dev/null

rm -f extensions.cnf server.csr

echo "==> Vérification de la chaîne de confiance ..."
openssl verify -CAfile ca.crt server.crt
echo "==> Vérification du SAN du certificat serveur ..."
openssl x509 -in server.crt -noout -ext subjectAltName

echo
echo "Certificats générés dans : $REPERTOIRE"
echo "  - ca.crt    (à distribuer aux clients pour verify-full/verify-ca)"
echo "  - server.crt/.key (montés dans le conteneur PostgreSQL)"