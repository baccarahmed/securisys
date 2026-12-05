# Securisys-Demo — Projet de stage d'ingénieur (6 semaines)

Ce dossier contient l'ensemble des livrables pour transformer le prototype
**Securisys-Demo** en un projet de stage crédible en entreprise.

## Documents de stage

| Fichier | Contenu | Quand |
|---------|---------|-------|
| `PROBLEMATIQUE.md` | Contexte, objectifs, non-objectifs, livrables, critères de succès | Semaine 1 |
| `CDC.md` | Cahier des charges fonctionnel et technique | Semaine 1 |
| `ARCHITECTURE.md` | Diagrammes C4, flux de données, modèle de données, zones de confiance | Semaine 2 |
| `DEPLOYMENT.md` | Guide d'installation entreprise (Docker, TLS, Nginx, variables d'env) | Semaine 3 |
| `TESTS.md` | Stratégie de tests, suite existante, nouveaux tests d'intégration, CI/CD | Semaine 4 |
| `RAPPORT.md` | Plan détaillé du rapport de stage (8 sections + annexes + planning) | Semaines 5-6 |

## Documents de sécurité (à la racine du projet)

| Fichier | Contenu |
|---------|---------|
| `SECURITY.md` | Politique de sécurité originale (gestion des secrets, durcissement) |
| `SECURITY_PROD.md` | Checklist de durcissement production (à cocher avant mise en prod) |

## Modifications apportées au projet

### Sécurité (durcissement)
* `api/app.py` : CORS restreint par défaut (localhost:8501), `*` uniquement via `SECURISYS_CORS_ORIGINS` ; rate limiting basique (fenêtre glissante, limite plus stricte sur `/api/auth/token` et `/api/phishing/classifier`).
* `SECURITY_PROD.md` : checklist complète de durcissement production.

### Déploiement Docker
* `docker-compose.yml` : ajoute les services `api`, `streamlit`, `nginx` ; `db` garde PostgreSQL 17 avec RLS.
* `docker/nginx/Dockerfile` : image Nginx reverse proxy TLS.
* `docker/nginx/default.conf` : terminaison TLS, rate limiting, headers de sécurité, WebSocket pour Streamlit.
* `docker/api/Dockerfile` : image FastAPI (uvicorn).
* `docker/streamlit/Dockerfile` : image Streamlit.
* `docker/nginx/tls/` : dossier pour certificats TLS (non versionnés).

### Qualité et tests
* `tests/test_integration.py` : tests d'intégration PostgreSQL + RLS (append-only, intégrité hachage, absence de mots de passe démo en dur).
* `Makefile` : nouvelles cibles (`test-integration`, `docker-up`, `docker-down`, `init-db`, `securite`).

## Lancement rapide

```bash
# 1. Générer la PKI et les certificats TLS
bash docker/gen_certs.sh
openssl req -x509 -nodes -days 365 -newkey rsa:2048 \
  -keyout docker/nginx/tls/nginx.key -out docker/nginx/tls/nginx.crt \
  -subj "/CN=securisys.local/O=Entreprise/C=FR"

# 2. Configurer l'environnement
cp .env.example .env
# Éditer .env avec vos secrets

# 3. Démarrer la pile
make docker-up

# 4. Initialiser la base
make init-db

# 5. Accéder aux services
#   API :        https://localhost (via Nginx)
#   Swagger :    https://localhost/docs
#   Dashboard :  https://localhost (Streamlit via Nginx)
#   Tests :      make test
#   Intégration : make test-integration
```

## Planning prévisionnel (6 semaines)

| Semaine | Livrable |
|---------|----------|
| 1 | PROBLEMATIQUE.md, CDC.md, état de l'art |
| 2 | ARCHITECTURE.md, durcissement code (partie 1) |
| 3 | DEPLOYMENT.md, pile Docker complète |
| 4 | TESTS.md, tests d'intégration, CI/CD, durcissement (partie 2) |
| 5 | RAPPORT.md, rédaction du rapport |
| 6 | Finalisation, soutenance, rendu |
