# Nginx reverse proxy pour Securisys-Demo (entreprise)
FROM nginx:1.25-alpine

# Copie de la configuration
COPY default.conf /etc/nginx/conf.d/default.conf

# Répertoire pour les certificats TLS
RUN mkdir -p /etc/nginx/tls

# Les certificats sont montés via docker-compose (volumes ou bind mount)
# Exemple : openssl req -x509 -nodes -days 365 -newkey rsa:2048 \
#   -keyout docker/nginx/nginx.key -out docker/nginx/nginx.crt

EXPOSE 80 443

CMD ["nginx", "-g", "daemon off;"]
