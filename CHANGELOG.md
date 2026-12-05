# Changelog — Securisys

Tous les changements notables de ce projet sont documentés dans ce fichier.

Le format est basé sur [Keep a Changelog](https://keepachangelog.com/fr/1.1.0/),
et ce projet respecte le [Versioning Sémantique](https://semver.org/lang/fr/).

## [1.0.0] — 2026-12-05

### Ajouté
- Chaîne de sécurité complète : RLS PostgreSQL, TLS verify-full, MFA TOTP, JWT, Isolation Forest, playbook SIEM, anti-phishing TF-IDF + régression logistique
- Journal SIEM append-only avec chaîne de hachage SHA-256 immuable
- API FastAPI avec 12 endpoints (santé, alertes, journal, intégrité, comptes, verdicts, rapport, classifier, check-url, auth token/verify, rotate-key, summary)
- Dashboard Streamlit avec KPI, graphiques, formulaires de test live, administration tokens Gmail
- CI GitHub Actions multi-OS (Ubuntu + Windows) avec qualité, intégration PostgreSQL + RLS, et cycle planifié
- 181 tests pytest unitaires et d'intégration
- Détection de secrets avec gitleaks
- Docker Compose : PostgreSQL 17 + PKI TLS, FastAPI, Streamlit, Nginx reverse proxy

### Modifié
- Renommage du projet `securisys-demo` → `securisys`
- CORS restreint par défaut sur l'API
- Rate limiting basique sur les endpoints sensibles (`/api/auth/token`, `/api/phishing/classifier`)
- Secrets applicatifs déplacés vers variables d'environnement uniquement

### Sécurité
- Rôles PostgreSQL à moindre privilège (`app_admin`, `app_editeur`, `app_lecteur`, `app_observateur`)
- Journal append-only : l'éditeur écrit sans relire
- Chiffrement at-rest des tokens Gmail OAuth2 (DPAPI Windows ou AES-256-GCM)
- Audit trail des opérations crypto + purge TTL (90 jours)

[1.0.0]: https://github.com/baccarahmed/securisys/releases/tag/v1.0.0

---

## [0.1.0] — 2026-06-23

### Ajouté
- Initialisation du dépôt (prototype pédagogique)
- Schéma de base de données et contrôle d'accès RLS
- Génération de données fictives (seed)
- Détection d'anomalies par Isolation Forest
- Corpus et classifieur anti-phishing
- Pipeline Gmail OAuth2 (lecture seule)

[0.1.0]: https://github.com/baccarahmed/securisys/releases/tag/v0.1.0
