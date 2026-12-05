# Architecture — Securisys-Demo (stage 6 semaines)

## 1. Vue d'ensemble (C4 niveau 1 — Contexte)

```mermaid
flowchart LR
    subgraph Utilisateurs
        U1[Administrateur SOC]
        U2[Analyste sécurité]
        U3[Utilisateur métier]
    end

    subgraph "Périmètre stage (entreprise)"
        REVPROXY[Nginx Reverse Proxy TLS]
        API[FastAPI — API REST sécurisée]
        DASH[Streamlit — Tableau de bord]
    end

    subgraph Couche données
        DB[(PostgreSQL 17 — RLS, journal append-only)]
    end

    subgraph Externe (optionnel)
        GMAIL[Gmail API — lecture seule]
        GSB[Google Safe Browsing v5]
        VT[VirusTotal v3]
    end

    U1 -->|HTTPS| REVPROXY
    U2 -->|HTTPS| REVPROXY
    U3 -->|HTTP| DASH
    REVPROXY -->|HTTP| API
    DASH -->|HTTP| API
    API -->|TLS verify-full| DB
    API -->|OAuth2 readonly| GMAIL
    API -->|HTTPS| GSB
    API -->|HTTPS| VT
    DB -.->|Journal SIEM| DASH
```

## 2. Architecture détaillée (C4 niveau 2 — Conteneurs)

```
┌─────────────────────────────────────────────────────────────┐
│                   CLIENT (navigateur)                        │
└──────────────────┬──────────────────────────────────────────┘
                   │ HTTPS
                   ▼
┌─────────────────────────────────────────────────────────────┐
│              NGINX REVERSE PROXY (TLS termination)          │
│  - Port 443 / 8443                                           │
│  - Rate limiting basique                                     │
│  - CORS restreint                                            │
└──────────────────┬──────────────────────────────────────────┘
                   │ HTTP (localhost)
                   ▼
┌─────────────────────────────────────────────────────────────┐
│              FASTAPI API (uvicorn, port 8000)               │
│  - Auth JWT (HS256)                                          │
│  - MFA TOTP (garde admin)                                    │
│  - Endpoints : /api/sante, /api/alertes, /api/journal,       │
│    /api/verdicts, /api/rapport, /api/classifier, ...         │
└──────────────┬───────────────────────────────────────────────┘
               │ TCP localhost:55432 (TLS verify-full)
               ▼
┌─────────────────────────────────────────────────────────────┐
│           POSTGRESQL 17 (RLS, append-only journal)          │
│  - app_admin, app_editeur, app_lecteur, app_observateur      │
│  - security_events (hash SHA-256 chainé)                     │
└─────────────────────────────────────────────────────────────┘
```

Le dashboard Streamlit est accessible directement ou derrière le même reverse proxy sur un port dédié.

## 3. Flux de données principaux

### 3.1 Détection d'anomalies

```
Logs simulés (simulate_db_logs.py)
        │
        ▼
Entraînement Isolation Forest + playbook SIEM (train_isolation_forest.py)
        │
        ▼
Artefacts : model/isolation_forest.pkl, scaler.pkl, colonnes.json
        │
        ▼
Détection sur lot frais (detect_anomalies.py)
        │
        ▼
anomalies_detectees.csv  ──►  alertes_siem.py  ──►  security_events (PostgreSQL)
                                                                │
                                                                ▼
                                                        lecture_siem.py (app_observateur)
                                                                │
                                                                ▼
                                                        Dashboard / API
```

### 3.2 Anti-phishing

```
Corpus emails (simulate_emails.py)
        │
        ▼
Entraînement TF-IDF + régression logistique (train_model.py)
        │
        ▼
Artefacts : phishing_classifier/model.pkl, vectorizer.pkl
        │
        ▼
Classification (predict.py)  ──►  verdicts.csv
        │
        ▼
Cascade d'escalade : ML → Règles domaine → SIEM → GSB → VT
        │
        ▼
API : /api/phishing/classifier, /api/phishing/check-url
        │
        ▼
Dashboard : verdicts, distribution, formulaires live
```

### 3.3 Journal SIEM append-only

```
alerte détectée
        │
        ▼
app_editeur INSERT dans security_events
        │
        (SANS RETURNING — contrainte RLS)
        │
        ▼
hash_sha256 = SHA256(précédent || horodatage || type || user || gravité || description)
        │
        ▼
app_observateur SELECT (lecture seule, jamais l'éditeur)
        │
        ▼
Vérification intégrité : --verifier-hachage
```

## 4. Modèle de données simplifié

| Table | Rôles autorisés | Colonnes clés |
|-------|----------------|---------------|
| `users` | admin (ALL), editeur (SELECT), lecteur (SELECT restreint) | id, email, poste, departement, niveau_sensibilite |
| `financial_transactions` | admin (ALL), editeur (SELECT/INSERT/UPDATE), lecteur (SELECT) | reference, montant, statut, iban_beneficiaire |
| `sensitive_documents` | admin (ALL), editeur (CRUD propriétaire), lecteur (SELECT) | nom_fichier, classification (PUBLIC/INTERNE/CONFIDENTIEL/SECRET) |
| `security_events` | admin (ALL), editeur (INSERT only), observateur (SELECT) | type_evenement, description, gravite, hash_sha256 |

## 5. Sécurité — zones de confiance

| Zone | Composants | Contrôles |
|------|------------|-----------|
| Client | Navigateur utilisateur | HTTPS, certificat Nginx |
| Périmètre | Nginx Reverse Proxy | TLS termination, rate limiting, CORS restreint |
| Application | FastAPI + uvicorn | JWT Bearer, MFA TOTP (admin), validation d'entrée |
| Données | PostgreSQL 17 | TLS verify-full, RLS, append-only journal, moindres privilèges |
| Externe | Gmail, GSB, VT | OAuth2 readonly, clés API en variables d'environnement |

## 6. Technologies et versions

| Domaine | Technologie | Version |
|---------|-------------|---------|
| Langage | Python | 3.10+ (testé 3.13) |
| Base de données | PostgreSQL | 17 |
| API | FastAPI + Uvicorn | 0.115+ |
| Dashboard | Streamlit | 1.30+ |
| ML | scikit-learn, PyOD, joblib | 1.3+, 1.1+, 1.3+ |
| Auth | python-jose, pyotp | 3.3+, 2.0+ |
| Conteneurs | Docker, Docker Compose | latest |
| Reverse proxy | Nginx | latest |
| CI | GitHub Actions | Ubuntu + Windows |
| Tests | pytest | 8+ |
