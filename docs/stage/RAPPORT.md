# Plan détaillé — Rapport de stage d'ingénieur (6 semaines)

Ce document est le **plan de rédaction** du rapport de stage. Chaque section indique le contenu attendu et les fichiers sources du projet à consulter.

## Page de garde

* Titre : **Securisys — Plateforme de sécurisation d'entreprise : de prototype pédagogique à déploiement entreprise**
* Auteur : Baccar Ahmed
* Entreprise : [Nom de l'entreprise d'accueil]
* Encadrant entreprise : Aziza Zride
* Encadrant pédagogique : [Nom]
* Période du stage : du 23/06/2026 au 11/08/2026 (6 semaines)
* Date de soutenance : [Date de soutenance]
* Mention : données 100 % fictives, prototype pédagogique

## 1. Introduction (environ 5 pages)

### 1.1 Contexte de l'entreprise
* Présentation de l'entreprise d'accueil (secteur, taille, enjeux cybersécurité)
* Pourquoi une plateforme de démonstration de sécurité est utile (formation SOC, sensibilisation, audit)

### 1.2 Problématique
* Comment transformer un prototype pédagogique (Securisys-Demo) en un projet présentable et déployable en entreprise ?
* Quels durcissements sont nécessaires (sécurité, déploiement, documentation, qualité) ?

### 1.3 Objectifs du stage
* Documenter (cahier des charges, architecture, déploiement)
* Durcir (secrets, CORS, rate limiting, TLS, reverse proxy)
* Tester et qualifier (suite de tests, CI)
* Produire un rapport de stage et une soutenance

### 1.4 Périmètre et non-périmètre
* Ce qui est fait (durcissement, documentation, déploiement Docker)
* Ce qui n'est pas fait (réécriture du ML, SSO, cloud public)

## 2. État de l'art (environ 8 pages)

### 2.1 Contrôle d'accès et bases de données
* Row Level Security (RLS) dans PostgreSQL
* Principe du moindre privilège
* Journal d'audit append-only et chaîne de hachage (SHA-256)

### 2.2 Authentification et gestion des identités
* MFA TOTP (RFC 6238)
* JWT Bearer (RFC 7519, HS256)
* OAuth2 (scope gmail.readonly)

### 2.3 Détection d'anomalies
* Isolation Forest (PyOD, Liu et al. 2008)
* Playbook SIEM (règles déterministes apprises sur fenêtre de référence)
* Union des deux étages (approche SOC classique)

### 2.4 Détection de phishing
* TF-IDF + régression logistique
* Interprétabilité des modèles (RGPD Art. 22 — termes qui font pencher le verdict)
* Google Safe Browsing v5, VirusTotal v3 (escalade uniquement)

### 2.5 DevOps et déploiement sécurisé
* Docker, Docker Compose, Nginx reverse proxy
* TLS verify-full, PKI de démonstration
* CI/CD GitHub Actions

## 3. Conception (environ 10 pages)

### 3.1 Architecture logicielle (se référer à docs/stage/ARCHITECTURE.md)
* Diagramme C4 niveau 1 (contexte) et niveau 2 (conteneurs)
* Flux de données : détection, anti-phishing, journal SIEM
* Modèle de données (4 tables PostgreSQL)

### 3.2 Sécurité (se référer à docs/stage/CDC.md et SECURITY_PROD.md)
* Rôles et politiques RLS
* Chiffrement at-rest des tokens Gmail (DPAPI / AES-256-GCM)
* Audit trail des opérations crypto
* Purge TTL des tokens inutilisés

### 3.3 API et dashboard
* Endpoints FastAPI (liste complète)
* Authentification JWT + MFA TOTP
* Dashboard Streamlit (KPI, graphiques, formulaires live)

### 3.4 Choix technologiques justifiés
* Pourquoi Python, FastAPI, Streamlit, PostgreSQL, Docker, Nginx
* Pourquoi pas de cloud, pas de SSO (contrainte 6 semaines)

## 4. Réalisation (environ 10 pages)

### 4.1 Environnement de développement
* Installation (venv, requirements, contraintes)
* Configuration (.env, .env.example)
* Génération de la PKI (`docker/gen_certs.sh`)

### 4.2 Durcissement appliqué pendant le stage
* Suppression des mots de passe par défaut en dur (securisys/db_config.py garde)
* CORS restreint par défaut
* Rate limiting basique sur l'API
* Reverse proxy Nginx avec TLS (docker/nginx/, docker-compose.yml)
* Variables d'environnement pour tous les secrets

### 4.3 Chaîne complète (rejeu)
* Les 10 étapes de `scripts/rejouer_demo.py`
* Le cycle quotidien de `scripts/planificateur.py`

### 4.4 Captures d'écran et preuves de fonctionnement
* Dashboard Streamlit (KPIs, graphiques)
* Swagger UI de l'API
* Logs de détection d'anomalies
* Verdicts anti-phishing
* Vérification de l'intégrité du journal (--verifier-hachage)

## 5. Tests et qualité (environ 6 pages)

### 5.1 Suite de tests existante
* 181 tests pytest (1 ignoré)
* Couverture : API, MFA, phishing, détection, règles SIEM, features DB, safe browsing, VT, seed data, pipeline, rapport IA, auth Gmail

### 5.2 Nouveaux tests ajoutés pendant le stage
* Tests d'intégration PostgreSQL + RLS (`tests/test_integration.py`)
* Tests de durcissement (absence de secrets en dur, CORS, rate limiting)

### 5.3 CI/CD
* GitHub Actions (Ubuntu + Windows)
* Qualité : pytest + rejeu sans base
* Intégration : PostgreSQL + RLS + smoke test API
* Détection de secrets : gitleaks

## 6. Déploiement en entreprise (environ 6 pages)

### 6.1 Guide d'installation (se référer à docs/stage/DEPLOYMENT.md)
* Prérequis, PKI, variables d'environnement, docker compose
* Accès aux services (API, dashboard, Swagger)

### 6.2 Checklist de durcissement production (se référer à SECURITY_PROD.md)

## 7. Limites et pistes d'évolution (environ 4 pages)

### 7.1 Limites actuelles
* Données simulées uniquement
* Anti-phishing texte uniquement (pas d'analyse pièces jointes/images)
* MFA secret en fichier local (à déplacer vers un coffre-fort en prod)
* Pas de limitation de débit avancée (rate limiting basique uniquement)

### 7.2 Pistes d'évolution post-stage
* SSO / LDAP entreprise
* Analyse des pièces jointes et images pour l'anti-phishing
* Déploiement cloud (AWS/Azure)
* Monitoring (Prometheus, Grafana)

## 8. Conclusion (environ 3 pages)

* Synthèse de ce qui a été accompli en 6 semaines
* Apprentissages techniques (RLS, append-only, TLS, MFA, JWT, ML explicable)
* Apprentissages méthodologiques (cahier des charges, architecture, déploiement, rédaction de rapport)
* Valeur pour l'entreprise d'accueil

## Annexes

* Annexe A : Cahier des charges (docs/stage/CDC.md)
* Annexe B : Architecture détaillée (docs/stage/ARCHITECTURE.md)
* Annexe C : Guide de déploiement (docs/stage/DEPLOYMENT.md)
* Annexe D : Checklist de durcissement (SECURITY_PROD.md)
* Annexe E : Code source (lien vers le dépôt)

## Planning prévisionnel (6 semaines)

| Semaine | Livrable principal |
|---------|-------------------|
| 1 | Cahier des charges, état de l'art |
| 2 | Architecture, conception, durcissement code (partie 1) |
| 3 | Déploiement Docker + Nginx, guide d'installation |
| 4 | Tests d'intégration, CI/CD, durcissement code (partie 2) |
| 5 | Rédaction du rapport de stage |
| 6 | Finalisation, soutenance, rendu |
