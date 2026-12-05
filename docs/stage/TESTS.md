# Stratégie de tests — Securisys-Demo (stage 6 semaines)

## 1. Suite de tests existante

Le projet dispose déjà de **181 tests pytest** (1 ignoré), exécutables sans base de données :

| Fichier de test | Domaine couvert |
|-----------------|-----------------|
| `tests/test_api.py` | Endpoints FastAPI (auth optionnelle, JWT, tokens) |
| `tests/test_phishing.py` | Seuils de verdict, classifieur réel sur corpus simulé |
| `tests/test_detection.py` | Détection d'anomalies (Isolation Forest, playbook) |
| `tests/test_regles_siem.py` | Règles SIEM (volume, tentatives, IP externe, catalogue, action) |
| `tests/test_combiner_playbooks.py` | Fusion de playbooks multi-fenêtres |
| `tests/test_features_db_logs.py` | Ingénierie des features (alignement sur modèle) |
| `tests/test_mfa_totp.py` | Authentification TOTP |
| `tests/test_auth_gmail_encryption.py` | Chiffrement des tokens Gmail |
| `tests/test_seed_data.py` | Seed de données fictives |
| `tests/test_pipeline.py` | Pipeline Gmail |
| `tests/test_rapport_ia.py` | Rapport d'audit NLG / LLM |
| `tests/test_regles_domaines.py` | Règles de domaine anti-phishing |
| `tests/test_safe_browsing_v5.py` | Google Safe Browsing (mock) |
| `tests/test_virustotal_checker.py` | VirusTotal (mock) |
| `tests/test_simulate_db_logs.py` | Génération de logs |
| `tests/test_lecture_siem.py` | Lecture du journal SIEM |
| `tests/test_alertes_siem.py` | Insertion alertes + intégrité hachage |
| `tests/test_extractors.py` | Extraction de liens / texte visible |
| `tests/test_mesures.py` | Fonctions métier pandas (dashboard) |
| `tests/test_admin_endpoints.py` | Endpoints admin (rotate-key, purge) |

Lancement : `make test` ou `python -m pytest`

## 2. Nouveaux tests ajoutés pendant le stage

### 2.1 Tests d'intégration PostgreSQL + RLS (`tests/test_integration.py`)

Ces tests nécessitent une base de données PostgreSQL démarrée (Docker). Ils vérifient :

| Test | Ce qui est vérifié |
|------|-------------------|
| `test_rls_lecteur_voit_propre_departement` | Un lecteur ne voit que ses lignes / département |
| `test_rls_editeur_ne_relit_pas_journal` | L'éditeur INSERT mais ne SELECT pas security_events (append-only) |
| `test_rls_observateur_lecture_journal` | L'observateur lit security_events |
| `test_integrite_hachage_chaine` | La chaîne SHA-256 est valide après insertion |
| `test_seed_donnees_fictives` | Le seed crée les 4 tables avec le bon nombre de lignes |
| `test_mot_de_passe_pas_en_dur` | Aucun mot de passe `mdp_*_demo` n'apparaît dans le code source |

Ces tests sont marqués avec le marqueur pytest `integration` et ne s'exécutent que si une base est disponible.

### 2.2 Tests de durcissement

| Test | Ce qui est vérifié |
|------|-------------------|
| `test_cors_origins_pas_etoile` | Par défaut, CORS n'est pas `*` (sauf variable d'env explicite) |
| `test_rate_limiting_present` | Le middleware de rate limiting est actif sur les endpoints sensibles |
| `test_secrets_env_uniquement` | Les clés API sont lues depuis l'environnement, pas en dur |

## 3. CI/CD (GitHub Actions)

Le workflow `.github/workflows/ci.yml` exécute :

1. **Qualité** (Ubuntu + Windows) : pytest + rejeu sans base + détection de secrets (gitleaks)
2. **Intégration** (Linux uniquement) : PostgreSQL + RLS + smoke test API
3. **Cycle planifié** : cycle SIEM quotidien supplémentaire, journalisé

## 4. Comment lancer les tests

```bash
# Tous les tests (sans base de données)
make test

# Tests d'intégration uniquement (nécessite Docker + base démarrée)
python -m pytest -m integration

# Tests avec couverture
python -m pytest --cov=.
```

## 5. Critères d'acceptation qualité

* Tous les 181 tests existants passent.
* Les nouveaux tests d'intégration passent sur une base PostgreSQL propre.
* Aucun secret n'est détecté par `gitleaks git --redact`.
* Le rate limiting est présent sur `/api/auth/token` et `/api/phishing/classifier`.
