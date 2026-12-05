# 🛡️ Securisys

**Plateforme de sécurisation d'entreprise** — détection d'anomalies, anti-phishing explicable, journal SIEM inviolable, contrôle d'accès RLS et MFA TOTP. Données **100 % fictives**.

[![CI Quality](https://img.shields.io/github/actions/workflow/status/baccarahmed/securisys/.github/workflows/ci.yml?label=CI%20Quality&branch=master)](https://github.com/baccarahmed/securisys/actions)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/Python-3.10+-blue.svg)](https://python.org)
[![PostgreSQL 17](https://img.shields.io/badge/PostgreSQL-17-blue.svg)](https://postgresql.org)
[![Security: gitleaks](https://img.shields.io/badge/Security-gitleaks-green.svg)](SECURITY.md)
[![Stage Ingénieur](https://img.shields.io/badge/Stage-Ingénieur-6%20semaines-or.svg)](docs/stage/)

> **Projet de stage d'ingénieur — Cybersécurité**  
> Réalisé par **Baccar Ahmed** sous l'encadrement de **Aziza Zride**  
> Période : 23/06/2026 → 11/08/2026 (6 semaines)  
> Dépôt : <https://github.com/baccarahmed/securisys>

Securisys montre comment assembler, avec des outils libres, une chaîne de sécurité complète : contrôle d'accès PostgreSQL (RLS), TLS `verify-full`, MFA TOTP, détection d'anomalies (Isolation Forest + playbook SIEM), anti-phishing explicable (TF-IDF + régression logistique), API FastAPI, dashboard Streamlit et journal SIEM append-only (chaîne de hachage SHA-256). Chaque brique est mise en œuvre et vérifiée par des tests automatisés (181 tests).

> ⚠️ Prototype pédagogique réalisé dans le cadre d'études d'ingénieur en cybersécurité. Données fictives uniquement — ce n'est pas un produit prêt pour la production.

---

## Points clés

- **RLS PostgreSQL append-only** : rôles à moindre privilège, écriture et
  relecture séparées.
- **TLS `verify-full`** entre Python et PostgreSQL, avec une PKI de
  démonstration générée localement.
- **MFA TOTP** pour l'accès administrateur, **JWT** pour l'API.
- **Détection d'anomalies** : Isolation Forest + playbook SIEM à seuils appris.
- **Anti-phishing explicable** : TF-IDF + régression logistique, avec les
  termes qui ont voté le verdict.
- **Journal SIEM inviolable** : chaîne de hachage SHA-256 dans
  `security_events`.
- **API FastAPI** documentée, **dashboard Streamlit**, **CI GitHub Actions**
  (Linux + Windows, intégration Docker).

---

## Architecture

```mermaid
flowchart LR
    G[Gmail OAuth2<br/>lecture seule] --> P[pipeline.py]
    S[Logs simulés] --> IF[Isolation Forest]
    IF --> PB[Playbook SIEM]
    PB --> DB[(PostgreSQL 17<br/>RLS append-only)]
    P --> DB
    E[Emails fictifs] --> PH[Anti-phishing<br/>TF-IDF + régression logistique]
    PH --> DB
    DB --> D[Dashboard Streamlit]
    DB --> R[Rapport NLG<br/>Ollama optionnel]
    API[FastAPI] --> DB
    D --> API
```

| Couche | Module | Rôle |
|---|---|---|
| Base & RLS | `database/` | Schéma, rôles, politiques RLS, seed, journal |
| Authentification | `auth/` | MFA TOTP (2ᵉ facteur) |
| Détection d'anomalies | `ai_modules/` | Isolation Forest + playbook SIEM |
| Anti-phishing | `email_security/` | Classification SPAM / hameçonnage + règles de domaine |
| Gmail | `gmail_security_module/` | Pipeline Gmail → journal PostgreSQL |
| Rapport d'audit | `rapport_ia/` | NLG par règles, ou LLM local Ollama en option |
| API HTTP | `api/` | FastAPI — santé, alertes, journal, verdicts, rapport, auth |
| Dashboard | `dashboard/` | Streamlit — consolidation des signaux |
| Ordonnanceur | `scripts/planificateur.py` | Cycle SIEM quotidien idempotent |

---

## Stack

| Domaine | Outils |
|---|---|
| Langage | Python 3.10+ (testé avec 3.13) |
| Base | PostgreSQL 17, psycopg2 |
| Données / ML | pandas, scikit-learn, PyOD, joblib |
| API | FastAPI, Uvicorn, python-jose, passlib |
| Interface | Streamlit |
| Gmail | Google API Python Client, OAuth2 |
| Conteneurs | Docker, Docker Compose |
| CI | GitHub Actions (Ubuntu + Windows) |
| Qualité | pytest, gitleaks |

---

## Sécurité

| Mesure | Mise en œuvre |
|---|---|
| Moindre privilège | Rôles `app_admin`, `app_editeur`, `app_lecteur`, `app_observateur` |
| Journal append-only | `security_events` + politiques RLS ; l'éditeur écrit sans relire |
| Intégrité | Chaîne de hachage SHA-256 vérifiable (`--verifier-hachage`) |
| Transport | TLS PostgreSQL `verify-full`, CA locale |
| Authentification | MFA TOTP pour l'admin, JWT pour l'API |
| Jetons Gmail | AES-256-GCM avec `SECURISYS_MASTER_KEY`, ou DPAPI sous Windows |
| Secrets | Variables d'environnement, `.env` ignoré, `gitleaks` en local |
| Données | Corpus et journaux fictifs, aucune donnée personnelle réelle |

Les secrets ne sont **jamais** versionnés. Voir [`SECURITY.md`](SECURITY.md)
pour la politique de signalement et la liste des fichiers exclus.

---

## Démarrage rapide

### Prérequis

- Docker + Docker Compose
- Python 3.10+ (3.13 recommandé)
- Git Bash ou WSL sous Windows pour `docker/gen_certs.sh`

### 1. Cloner et générer la PKI de démonstration

```bash
git clone <url-du-depot>
cd securisys
bash docker/gen_certs.sh
```

### 2. Démarrer PostgreSQL

```bash
docker compose up -d --wait
```

Le conteneur écoute sur `localhost:55432` et applique automatiquement
`database/schema.sql` puis `database/access_control.sql`.

### 3. Installer les dépendances Python

```bash
python -m venv .venv

# Windows (PowerShell)
.venv\Scripts\Activate.ps1
# Linux / macOS
source .venv/bin/activate

pip install -r requirements.txt -c constraints.txt
```

### 4. Configurer l'environnement

```bash
cp .env.example .env
# Windows PowerShell : Copy-Item .env.example .env
```

Renseigner au minimum les secrets applicatifs dans `.env` :

```bash
python -c "import base64,secrets; print(base64.urlsafe_b64encode(secrets.token_bytes(32)).decode())"
```

Les clés VirusTotal / Safe Browsing sont **optionnelles** pour la démo locale.
Les tests les simulent.

### 5. Initialiser et rejouer la démonstration

```bash
python database/seed_data.py --reset
python scripts/rejouer_demo.py
```

Avec la base et la suite pytest :

```bash
python scripts/rejouer_demo.py --avec-bd --tests
```

### 6. Lancer le dashboard

```bash
streamlit run dashboard/app.py
# ou double-cliquer start_dashboard.bat sous Windows
```

### 7. Lancer l'API

```bash
uvicorn api.app:app --host 127.0.0.1 --port 8443
```

Documentation interactive : <http://127.0.0.1:8443/docs>

---

## API HTTP

| Méthode | Route | Usage |
|---|---|---|
| GET | `/api/sante` | Santé de l'API et de la base |
| GET | `/api/alertes` | Alertes SIEM |
| GET | `/api/journal` | Journal append-only |
| GET | `/api/integrite` | Vérification de la chaîne de hachage |
| GET | `/api/comptes` | Comptes / rôles |
| GET | `/api/verdicts` | Verdicts anti-phishing |
| GET | `/api/rapport` | Données du rapport d'audit |
| GET | `/api/summary` | Agrégats pour le dashboard |
| POST | `/api/auth/token` | Obtention d'un JWT |
| POST | `/api/auth/verify` | Vérification TOTP |
| POST | `/api/phishing/classifier` | Classification d'un texte |
| POST | `/api/phishing/check-url` | Vérification d'une URL |
| POST | `/api/admin/rotate-key` | Rotation de la clé de chiffrement |

Exemple :

```bash
curl http://127.0.0.1:8443/api/sante
curl "http://127.0.0.1:8443/api/verdicts?limite=5"
```

L'authentification admin combine JWT et code TOTP :

```bash
python auth/mfa_totp.py --init     # génère le secret + QR
python auth/mfa_totp.py --guard    # protège l'accès admin
```

---

## Tests et CI

```bash
python -m pytest
```

État local (octobre 2026) : **181 tests passés, 1 ignoré**, en environ
1 min 45 s. La suite ne nécessite pas PostgreSQL.

La CI GitHub Actions (`.github/workflows/ci.yml`) exécute :

1. **Qualité** sur Ubuntu et Windows : pytest + rejeu sans base.
2. **Intégration** sur Linux : PostgreSQL + RLS + smoke test API.
3. **Cycle planifié** : un cycle SIEM quotidien supplémentaire, journalisé.

---

## Résultats de démonstration

| Indicateur | Valeur | Contexte |
|---|---|---|
| Attaques détectées | 26 / 26 | Lot inédit généré par le simulateur |
| Faux positifs (anomalies) | 0 | Même lot de démonstration |
| Rappel anti-phishing | 100 % | Corpus synthétique |
| Précision anti-phishing (seuil 0,5) | 100 % | 500 messages sains |
| Accuracy anti-phishing | 1,0 | 680 messages synthétiques |

À seuil 0,35, quatre faux positifs apparaissent (`fp=4`) : le seuil 0,5 est
celui utilisé par défaut. **Ces chiffres ne constituent pas un benchmark
réel.** Le corpus est petit, synthétique et les classes sont volontairement
séparables. Ils montrent que la chaîne fonctionne de bout en bout, pas sa
performance sur du trafic de production. Les résultats détaillés sont dans
[`rapport_evaluation_phishing.json`](rapport_evaluation_phishing.json) et
[`docs/synthese_fin_projet.md`](docs/synthese_fin_projet.md).

---

## Retours d'expérience

Quelques pièges réels rencontrés pendant le développement, documentés dans le
code et la synthèse :

- **RLS et `INSERT`** : un `INSERT` a aussi besoin du privilège `SELECT` pour
  être autorisé ; `INSERT ... RETURNING` échoue sans politique de lecture.
  Le journal est donc écrit sans `RETURNING`, puis relu par le rôle
  observateur.
- **Isolation Forest seul est insuffisant** : il détecte les déviations
  volumétriques mais reste aveugle aux attaques « dans les clous ». Le
  jumelage avec un playbook à seuils appris corrige cet angle mort.
- **TLS en conteneur** : permissions `600` sur la clé, chemin de la CA et
  `verify-full` doivent être testés au redémarrage, pas seulement au build.
- **Windows / MSYS** : la PKI et l'encodage console demandent des précautions
  spécifiques ; les scripts les documentent.

---

## Limites connues

- **Données simulées** : les métriques mesurent la capacité de la chaîne, pas
  sa maturité sur du trafic réel.
- **Anti-phishing** : pas d'analyse des pièces jointes ni des images ; un
  hameçonnage sans lien ne repose que sur les mots.
- **Playbook SIEM** : dépend de la fenêtre de référence ; une dérive lente
  impose un ré-entraînement.
- **MFA** : le secret TOTP vit dans un fichier local de démonstration. En
  production, utiliser un coffre-fort.
- **Dashboard** : nécessite une base vivante et des données seedées.
- **Pas de durcissement production** : mots de passe de démo, CORS large,
  pas de reverse proxy ni de limitation de débit par défaut.

Voir [`SECURITY.md`](SECURITY.md) pour la checklist de durcissement.

---

## Structure du dépôt

```text
.
├── api/                    API FastAPI
├── auth/                   MFA TOTP
├── ai_modules/             Isolation Forest + playbook SIEM
├── dashboard/              Dashboard Streamlit
├── database/               Schéma, RLS, seed, journal, migrations
├── docker/                 PostgreSQL 17 + PKI de démonstration
├── docs/                   Synthèse, audit, connexion TLS
├── email_security/         Anti-phishing et règles de domaine
├── gmail_security_module/  Pipeline Gmail → journal
├── rapport_ia/             Rapport NLG / Ollama
├── scripts/                Rejeu, planificateur, tests manuels
├── securisys/              Config, JWT, chiffrement des jetons
├── tests/                  Suite pytest
├── .github/workflows/      CI GitHub Actions
├── docker-compose.yml
├── pyproject.toml
├── requirements.txt
├── constraints.txt
├── SECURITY.md
└── README.md
```

---

## Licence

Distribué sous **licence MIT** — voir [`LICENSE`](LICENSE).

## Informations de stage

| Élément | Détail |
|---------|--------|
| **Étudiant** | Baccar Ahmed |
| **Encadrant entreprise** | Aziza Zride |
| **Période** | Du 23/06/2026 au 11/08/2026 |
| **Durée** | 6 semaines |
| **Dépôt GitHub** | <https://github.com/baccarahmed/securisys> |

---

Projet de stage d'ingénieur en cybersécurité · <https://github.com/baccarahmed/securisys>
