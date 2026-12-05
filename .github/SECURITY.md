# Politique de sécurité — Securisys

## Versions supportées

| Version | Support        |
|---------|----------------|
| 1.x     | ✅ Correctifs de sécurité |

## Signaler une vulnérabilité

**Ne pas ouvrir d'issue publique** pour une vulnérabilité de sécurité.

Utilisez les **Security Advisories** privées de ce dépôt :
1. Allez dans l'onglet **Security** du dépôt GitHub
2. Cliquez sur **Report a vulnerability**
3. Décrivez la version concernée, les étapes de reproduction et l'impact

Nous traiterons votre signalement dans les meilleurs délais.

## Gestion des secrets

Les fichiers suivants ne doivent **jamais** être versionnés :
* `.env`, `*.env`
* `gmail_credentials.json`, `.gmail_token.json`, `*.dpapi.json`
* `auth/.admin_totp.secret`
* `docker/tls/*.key`, `*.pem`
* `*.pkl`, `*.joblib`

Avant chaque push : `gitleaks git --redact` et `git status --short`.
