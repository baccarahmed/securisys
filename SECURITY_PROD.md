# Checklist de durcissement production — Securisys-Demo

Cette checklist complète `SECURITY.md`. Elle doit être cochée avant toute mise en production ou présentation en entreprise.

## 1. Variables d'environnement et secrets

- [ ] `.env` est configuré avec des valeurs fortes (aucun champ vide sauf optionnel)
- [ ] `SECURISYS_DB_PASSWORD` est défini (pas de mot de passe par défaut)
- [ ] `SECURISYS_DB_PW_ADMIN/EDITEUR/LECTURE/OBSERVATEUR` sont définis
- [ ] `SECURISYS_MASTER_KEY` est généré (32 octets base64url)
- [ ] `SECURISYS_JWT_SECRET` est généré (pas `dev-only-change-me-in-prod!!`)
- [ ] `SECURISYS_HMAC_SECRET` est défini
- [ ] `SECURISYS_ENV=production` (refuse les mots de passe démo)
- [ ] `SECURISYS_AUTH_OPTIONAL=0`
- [ ] `SECURISYS_API_ALLOW_DEMO_FALLBACK=0`
- [ ] `.env` est bien dans `.gitignore` et non versionné
- [ ] `gitleaks git --redact` ne révèle aucun secret

## 2. Base de données et RLS

- [ ] `database/schema.sql` et `database/access_control.sql` sont appliqués
- [ ] Les 4 rôles existent avec des mots de passe forts
- [ ] `app_editeur` ne peut pas SELECT sur `security_events` (append-only vérifié)
- [ ] `app_observateur` peut seulement lire `security_events`
- [ ] TLS `verify-full` est activé pour PostgreSQL
- [ ] La CA (`docker/tls/ca.crt`) est déployée sur les clients

## 3. API HTTP (FastAPI)

- [ ] CORS est restreint (`SECURISYS_CORS_ORIGINS` pointe vers les domaines réels, pas `*`)
- [ ] Rate limiting est actif sur les endpoints sensibles (`/api/auth/token`, `/api/phishing/classifier`)
- [ ] L'authentification JWT est obligatoire (pas de contournement en dehors des tests)
- [ ] Le token TOTP est provisionné pour l'accès admin (`python auth/mfa_totp.py --init`)

## 4. Reverse proxy (Nginx)

- [ ] Nginx est devant FastAPI avec terminaison TLS
- [ ] Certificats TLS sont en place (remplacer les auto-signés par un certificat interne ou CA reconnue)
- [ ] Rate limiting Nginx est configuré par IP
- [ ] En-têtes de sécurité sont présents (`X-Frame-Options`, `X-Content-Type-Options`, `HSTS`)

## 5. Tokens Gmail OAuth2

- [ ] `gmail_credentials.json` est hors du dépôt (dans `.gitignore`)
- [ ] `.gmail_token.json` est chiffré (DPAPI ou AES-256-GCM)
- [ ] `SECURISYS_TOKEN_ENCRYPT=1`
- [ ] `SECURISYS_MASTER_KEY` est défini si backend AES
- [ ] Purge TTL configurée (`SECURISYS_TOKEN_PURGE_DAYS=90`)

## 6. Données et confidentialité

- [ ] Aucune donnée personnelle réelle n'est utilisée (corpus fictifs uniquement)
- [ ] Les données de test sont clairement identifiées comme fictives
- [ ] Les logs ne contiennent pas de secrets ni de données sensibles

## 7. Déploiement et opérations

- [ ] `docker compose up -d` démarre tous les services
- [ ] Les volumes de données (`db_data`) sont sauvegardés régulièrement
- [ ] Les logs des conteneurs sont collectés
- [ ] Le dashboard Streamlit est accessible uniquement sur le réseau interne (ou derrière authentification)

## 8. Tests et qualité

- [ ] `make test` passe (181 tests)
- [ ] `gitleaks git --redact` est propre
- [ ] Les tests d'intégration PostgreSQL passent sur base propre

## En cas de fuite suspectée

1. Révoquer la clé concernée (VirusTotal, Google Safe Browsing, Google Cloud/OAuth, JWT)
2. Régénérer `SECURISYS_MASTER_KEY`, `SECURISYS_JWT_SECRET`, `SECURISYS_HMAC_SECRET`
3. Régénérer la PKI locale (`bash docker/gen_certs.sh`)
4. Purger l'historique Git si nécessaire (`git filter-repo`) et prévenir les collaborateurs
5. Vérifier l'absence de secret avec `gitleaks git`
