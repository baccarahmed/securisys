# Cahier des charges — Securisys-Demo (stage 6 semaines)

## 1. Périmètre fonctionnel

| Module | Fonctionnalités attendues | Statut |
|--------|---------------------------|--------|
| Base de données | 4 tables (users, financial_transactions, sensitive_documents, security_events), RLS par département/propriétaire, journal append-only | Existant |
| Authentification | MFA TOTP pour l'admin, JWT HS256 pour l'API, rôles reader/analyst/admin | Existant |
| Détection d'anomalies | Isolation Forest + playbook SIEM, justeification explicable en français | Existant |
| Anti-phishing | TF-IDF + régression logistique, cascade d'escalade (domaine, SIEM, GSB, VT) | Existant |
| API HTTP | Endpoints santé, alertes, journal, intégrité, comptes, verdicts, rapport, classifier, check-url, auth | Existant |
| Dashboard | Streamlit, KPIs, graphiques, formulaires de test live, administration tokens Gmail | Existant |
| Rapport d'audit | NLG par règles, option LLM local Ollama | Existant |
| Pipeline quotidien | Rejeu idempotent, purge des alertes, cycle SIEM | Existant |

## 2. Périmètre technique — Ajouts pour le stage

### 2.1 Sécurité (durcissement)

| Exigence | Description | Fichier concerné |
|----------|-------------|------------------|
| Aucun mot de passe par défaut en dur | Supprimer `mdp_admin_demo`, etc. du code source ; les lire uniquement depuis variables d'environnement | `securisys/db_config.py`, `database/access_control.sql`, `api/app.py` |
| CORS restreint | Par défaut, `SECURISYS_CORS_ORIGINS` doit pointer vers le dashboard réel, pas `*` | `api/app.py`, `.env.example` |
| Rate limiting basique | Limiter le nombre de requêtes par IP/minute sur les endpoints sensibles (auth, classifier) | `api/app.py` (nouveau middleware) |
| Reverse proxy TLS | Nginx devant FastAPI avec certificat TLS (auto-signé ou interne) | `docker/nginx/`, `docker-compose.yml` |
| Secrets hors code | Toutes les clés API (VT, GSB, JWT, HMAC) lues depuis `.env` ou variables d'environnement, jamais en dur | `config_secrets.py`, `.env.example` |

### 2.2 Déploiement

| Exigence | Description | Fichier concerné |
|----------|-------------|------------------|
| Docker Compose entreprise | Services : PostgreSQL, FastAPI, Streamlit, Nginx reverse proxy | `docker-compose.yml` |
| Guide d'installation | Étapes pas à pas pour un administrateur système | `docs/stage/DEPLOYMENT.md` |
| Variables d'environnement | `.env.example` complet et documenté | `.env.example` |

### 2.3 Qualité

| Exigence | Description | Fichier concerné |
|----------|-------------|------------------|
| Tests d'intégration | Au moins un test PostgreSQL + RLS dans `tests/` | `tests/test_integration.py` |
| CI GitHub Actions | Workflow existant maintenu, ajout d'un job de build Docker | `.github/workflows/ci.yml` |
| Lint / qualité | `gitleaks` pour détecter les secrets, `ruff` ou `flake8` optionnel | `.github/workflows/ci.yml` |

## 3. Contraintes de livrable

* Le code doit rester en français (docstrings, commentaires, messages d'erreur).
* Aucune donnée personnelle réelle n'est utilisée.
* Le prototype reste utilisable sans base de données (mode démo CSV).

## 4. Acceptation (Definition of Done)

* `make demo` lance la chaîne complète sans base de données.
* `make demo-bd` lance la chaîne avec PostgreSQL (nécessite Docker).
* `make test` exécute les 181 tests + les nouveaux tests d'intégration.
* Aucun secret n'apparaît dans `git status` ou `gitleaks git --redact`.
* Le reverse proxy Nginx est configuré et documenté.
