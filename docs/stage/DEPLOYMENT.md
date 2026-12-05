# Guide de déploiement entreprise — Securisys-Demo

Ce guide permet à un administrateur système de déployer Securisys-Demo dans un environnement entreprise (Linux, Docker, TLS).

## 1. Prérequis

| Outil | Version minimale |
|-------|------------------|
| Docker | 24.x |
| Docker Compose | v2 |
| OpenSSL | 3.x (pour générer les certificats TLS) |
| Git | 2.x |

## 2. Cloner le dépôt

```bash
git clone <url-du-depot>
cd securisys
```

## 3. Générer la PKI et les certificats TLS

Le prototype utilise une PKI de démonstration pour PostgreSQL (TLS verify-full) et Nginx.

```bash
# Générer les certificats pour PostgreSQL (mini-PKI locale)
bash docker/gen_certs.sh

# Générer un certificat auto-signé pour Nginx (à remplacer par un certificat interne en production)
openssl req -x509 -nodes -days 365 -newkey rsa:2048 \
  -keyout docker/nginx/nginx.key \
  -out docker/nginx/nginx.crt \
  -subj "/CN=securisys.local/O=Entreprise/C=FR"
```

> ⚠️ En production, remplacer `nginx.crt` / `nginx.key` par un certificat délivré par l'interne de l'entreprise ou une CA reconnue.

## 4. Configurer les variables d'environnement

```bash
cp .env.example .env
```

Éditer `.env` avec les valeurs adaptées à l'environnement :

```env
# PostgreSQL
SECURISYS_DB_HOST=localhost
SECURISYS_DB_PORT=55432
SECURISYS_DB_NAME=securisys_demo
SECURISYS_DB_USER=app_admin
SECURISYS_DB_PASSWORD=<mot_de_passe_fort>

# Rôles PostgreSQL (moindres privilèges)
SECURISYS_DB_PW_ADMIN=<mdp_admin>
SECURISYS_DB_PW_EDITEUR=<mdp_editeur>
SECURISYS_DB_PW_LECTURE=<mdp_lecteur>
SECURISYS_DB_PW_OBSERVATEUR=<mdp_observateur>

# TLS
SECURISYS_DB_SSLMODE=verify-full
SECURISYS_DB_SSLROOTCERT=docker/tls/ca.crt

# Secrets applicatifs (générer avec : python -c "import base64,secrets; print(base64.urlsafe_b64encode(secrets.token_bytes(32)).decode())")
SECURISYS_MASTER_KEY=<cle_aes_32_octets_base64url>
SECURISYS_JWT_SECRET=<cle_jwt_aleatoire>
SECURISYS_JWT_TTL_MIN=30
SECURISYS_HMAC_SECRET=<cle_hmac_aleatoire>

# Chiffrement token Gmail
SECURISYS_TOKEN_ENCRYPT=1
SECURISYS_TOKEN_PURGE_DAYS=90

# API
SECURISYS_API_URL=http://127.0.0.1:8000
SECURISYS_CORS_ORIGINS=https://securisys.local,http://localhost:8501
SECURISYS_AUTH_OPTIONAL=0
SECURISYS_API_ALLOW_DEMO_FALLBACK=0
SECURISYS_ENV=production

# Clés API externes (optionnelles, simulées si absentes)
VT_API_KEY=<cle_virustotal>
GSB_API_KEY=<cle_safe_browsing>

# Rapport LLM (optionnel)
OLLAMA_HOST=http://127.0.0.1:11434
```

> ⚠️ Le fichier `.env` ne doit **jamais** être versionné. Il est ignoré par Git via `.gitignore`.

## 5. Lancer l'infrastructure

```bash
# Construire et démarrer tous les services (PostgreSQL + FastAPI + Streamlit + Nginx)
docker compose up -d --build

# Vérifier l'état des conteneurs
docker compose ps

# Consulter les logs
docker compose logs -f
```

Services exposés :
| Service | Port interne | Port exposé | Usage |
|---------|--------------|-------------|-------|
| PostgreSQL | 5432 | 55432 | Base de données (TLS verify-full) |
| FastAPI | 8000 | 8000 | API REST (via Nginx) |
| Streamlit | 8501 | 8501 | Tableau de bord |
| Nginx | 80/443 | 80/443 | Reverse proxy TLS |

## 6. Initialiser la base de données

Une fois PostgreSQL démarré :

```bash
# Appliquer le schéma et le contrôle d'accès
docker compose exec db psql -U postgres -d securisys_demo -f /db-scripts/schema.sql
docker compose exec db psql -U postgres -d securisys_demo -f /db-scripts/access_control.sql

# Charger les données de démonstration
python database/seed_data.py --reset
```

## 7. Lancer la chaîne complète (mode démo, sans base requise pour les tests)

```bash
make demo
```

Ou avec base de données :

```bash
make demo-bd
```

## 8. Accéder aux services

| Accès | URL |
|-------|-----|
| API (via Nginx HTTPS) | `https://securisys.local` ou `https://localhost:8443` |
| Documentation API Swagger | `https://localhost:8443/docs` |
| Healthcheck | `https://localhost:8443/api/sante` |
| Dashboard Streamlit | `http://localhost:8501` |

## 9. Exécuter les tests

```bash
# Tests unitaires (sans base de données)
make test

# Ou directement
python -m pytest
```

## 10. Arrêter et nettoyer

```bash
# Arrêter les services (conserve les données)
docker compose stop

# Arrêter et supprimer les conteneurs (conserve le volume de données)
docker compose down

# Supprimer tout y compris les données (à faire avec précaution)
docker compose down -v
```

## 11. Checklist de déploiement entreprise

- [ ] `.env` configuré avec des secrets forts (aucun mot de passe démo)
- [ ] Certificats TLS Nginx en place (remplacer les auto-signés en prod)
- [ ] `SECURISYS_ENV=production` (refuse les mots de passe par défaut)
- [ ] `SECURISYS_AUTH_OPTIONAL=0`
- [ ] `SECURISYS_API_ALLOW_DEMO_FALLBACK=0`
- [ ] `SECURISYS_CORS_ORIGINS` restreint aux domaines de l'entreprise
- [ ] Clés API VT / GSB configurées ou simulées
- [ ] Tests passés (`make test`)
- [ ] Sauvegarde du volume `db_data` planifiée
