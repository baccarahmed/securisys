# Politique de sécurité — Securisys-Demo

## Périmètre

Securisys-Demo est un **prototype pédagogique** destiné à la démonstration.
Il ne doit pas être exposé sur Internet ni utilisé pour traiter des données
réelles sans un durcissement préalable. Les données livrées sont fictives.

## Signaler une vulnérabilité

Merci de **ne pas ouvrir d'issue publique** pour une vulnérabilité.

Utiliser les *Security Advisories* privées du dépôt GitHub :

1. onglet **Security** du dépôt ;
2. **Report a vulnerability** ;
3. décrire la version concernée, les étapes de reproduction et l'impact.

Aucune adresse e-mail personnelle n'est publiée. Les signalements sont
traités dès que possible, sans engagement de délai contractuel.

## Gestion des secrets

Les fichiers suivants ne doivent **jamais** être versionnés :

| Fichier / motif | Contenu sensible |
|---|---|
| `.env` | clés API, secrets JWT/HMAC, mot de passe master |
| `gmail_credentials.json` | identifiant OAuth Google |
| `.gmail_token.json`, `*.token.json`, `*.dpapi.json` | jetons OAuth |
| `_rapport_oauth_diagnostic.json` | diagnostic local (chemins, compte) |
| `auth/.admin_totp.secret` | secret MFA TOTP |
| `docker/tls/*.key`, `*.pem`, `*.srl`, `*.csr` | clés privées de la PKI de démo |
| `*.pkl`, `*.joblib` | modèles entraînés localement |

Le `.gitignore` couvre ces fichiers. Vérifier malgré tout avant chaque envoi :

```bash
gitleaks git --redact
git status --short
```

### En cas de fuite suspectée

1. **Révoquer** la clé concernée chez le fournisseur (VirusTotal, Google Safe
   Browsing, Google Cloud/OAuth, etc.) — la révocation est prioritaire sur le
   nettoyage de l'historique Git.
2. Régénérer les secrets applicatifs (`SECURISYS_MASTER_KEY`,
   `SECURISYS_JWT_SECRET`, `SECURISYS_HMAC_SECRET`).
3. Régénérer la PKI locale (`bash docker/gen_certs.sh`).
4. Purger l'historique Git si nécessaire (`git filter-repo`) et prévenir les
   collaborateurs.
5. Vérifier l'absence de secret dans l'historique avec `gitleaks git`.

## Durcissement avant une mise en production

- Passer `SECURISYS_ENV=production` et définir des mots de passe PostgreSQL
  forts ; les mots de passe `mdp_*_demo` sont refusés dans cet environnement.
- Désactiver les modes de démonstration :
  `SECURISYS_AUTH_OPTIONAL=0`, `SECURISYS_API_ALLOW_DEMO_FALLBACK=0`.
- Utiliser une PKI interne ou une CA reconnue, avec `verify-full`.
- Placer le secret TOTP dans un coffre-fort (Vault, KMS, secret manager), pas
  dans un fichier local.
- Restreindre `SECURISYS_CORS_ORIGINS` au dashboard réel.
- Exécuter l'API derrière un reverse proxy TLS, avec limitation de débit et
  journaux d'accès.
- Appliquer le moindre privilège aux rôles PostgreSQL ; ne pas utiliser
  `app_admin` pour les lectures courantes.
- Sauvegarder la base et tester la restauration.
- Épingler les dépendances (`constraints.txt`) et surveiller les CVE.

## Utilisation responsable

- Le module Gmail est en **lecture seule** ; ne pas l'utiliser sur une boîte
  dont vous n'êtes pas propriétaire.
- Les vérifications VirusTotal / Safe Browsing doivent respecter les
  conditions d'utilisation de ces services (quotas, clés personnelles).
- Ce projet n'est pas un outil offensif et ne doit pas être détourné pour
  scanner ou attaquer des systèmes tiers.

## Versions

| Version | Support |
|---|---|
| 1.x (prototype) | corrections de sécurité au mieux, sans engagement |
