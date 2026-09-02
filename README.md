# Securisys-Demo

Plateforme de **sécurisation d'entreprise** — **prototype libre et indépendant**,
tout en français, à partir de données **100 % fictives** (aucune donnée réelle).

Cover unit testé, intégration PostgreSQL + RLS, anti-phishing, dashboard, API HTTP
et un cycle SIEM planifié. Chaque module est testable indépendamment.

---

## 🧱 Architecture en couches

| Couche | Module | Rôle |
|--------|--------|------|
| Base & RLS | `database/` | Schéma, rôles, politiques RLS (append-only) |
| Authentification | `auth/` | MFA TOTP (2ᵉ facteur) |
| Détection d'anomalies | `ai_modules/` | Isolation Forest + playbook SIEM |
| Anti-phishing | `email_security/` | Classification SPAM / hameçonnage (+ règles de domaine) |
| Rapport d'audit | `rapport_ia/` | NLG par règles (ou LLM local Ollama) |
| API HTTP | `api/` | FastAPI — santé, alertes, journal, verdicts, rapport |
| Dashboard | `dashboard/` | Streamlit — consolidation des signaux |
| Ordonnanceur | `scripts/planificateur.py` | Cycle SIEM quotidien (idempotent) |

> La vue d'ensemble complète, les choix et les limites figent dans
> [`docs/synthese_fin_projet.md`](docs/synthese_fin_projet.md).

---

## ⚡ Démarrage rapide

### 1. Base PostgreSQL sécurisée (TLS + RLS)

```bash
# 1. Génère la mini-PKI de démonstration (jamais versionnée, git-ignorée)
bash docker/gen_certs.sh

# 2. Monte le conteneur PostgreSQL (schema + access control + RLS)
docker compose up -d --wait
```

### 2. Dépendances Python

```bash
pip install -r requirements.txt -c constraints.txt
```

### 3. Rejouer la démonstration de bout en bout

```bash
python scripts/rejouer_demo.py --avec-bd --tests   # avec base + suite pytest
```

### 4. Tableau de bord

```bash
streamlit run dashboard/app.py
```

### 5. API HTTP

```bash
uvicorn api.app:app --host 0.0.0.0 --port 8443 --reload

# Endpoints
curl http://127.0.0.1:8443/api/sante
curl http://127.0.0.1:8443/api/alertes
curl http://127.0.0.1:8443/api/journal
curl http://127.0.0.1:8443/api/verdicts
curl http://127.0.0.1:8443/api/rapport
curl http://127.0.0.1:8443/api/integrite
curl -X POST "http://127.0.0.1:8443/api/auth/verify?code_totp=<6chiffres>"
```

---

## 🔐 Sécurité & immuabilité

- **RLS append-only** : `app_editeur` écrit mais ne relit jamais ;
  `app_observateur` lit (rôle de moindre privilège).
- **TLS `verify-full`** partout (via `docker/tls/ca.crt`) — les clés privées
  ne sont **jamais versionnées** (`.gitignore`).
- **Chaîne de hachage SHA-256** : chaque alerte du journal est liée à la
  précédente ; `alertes_siem.py --verifier-hachage` détecte toute altération.
- **Mots de passe** surchargés par variables d'env `SECURISYS_DB_*`
  (ex. `-c constraints.txt`, `SECURISYS_DB_SSLMODE=verify-full`).

## 🧪 Tests

```bash
python -m pytest          # suite non-régression (sans base)
python scripts/rejouer_demo.py --avec-bd --tests
```

La CI (`.github/workflows/ci.yml`) exécute : qualité (pytest, rejeu), intégration
(PostgreSQL + RLS + API smoke), et un cycle planifié.

## 📄 Licence

Distribué sous **licence MIT** (voir `LICENSE`).
