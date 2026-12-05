# Guide de contribution — Securisys

Merci de votre intérêt pour contribuer à **Securisys** ! Ce document décrit
la procédure à suivre pour proposer des modifications, signaler des bugs ou
ajouter des fonctionnalités.

## 1. Avant de commencer

* Lisez le [README](README.md) pour comprendre le projet.
* Consultez la [Charte de bonne conduite](CODE_OF_CONDUCT.md).
* Vérifiez qu'aucune [issue](https://github.com/baccarahmed/securisys/issues)
  ou [pull request](https://github.com/baccarahmed/securisys/pulls) ouverte ne
  couvre déjà votre sujet.

## 2. Signaler un bug ou proposer une amélioration

Ouvrez une issue en utilisant les modèles disponibles dans
`.github/ISSUE_TEMPLATE/`. Décrivez :

* Le contexte et les étapes de reproduction (pour un bug)
* Le comportement attendu vs le comportement observé
* Votre environnement (OS, Python, Docker)
* Toute capture d'écran ou log pertinent

## 3. Proposer une modification (Pull Request)

1. **Forkez** le dépôt et créez une branche depuis `master` :
   ```bash
   git checkout -b feat/ma-fonctionnalite
   ```
2. **Travaillez** sur votre modification.
3. **Testez** localement :
   ```bash
   make test            # tests unitaires
   make securite        # vérification absence de secrets (gitleaks)
   ```
4. **Commitez** en respectant la convention de commits :
   ```
   type(scope): description courte

   Exemple : feat(api): ajouter rate limiting sur /api/auth/token
   ```
   Types autorisés : `feat`, `fix`, `docs`, `ci`, `test`, `refactor`, `security`, `chore`.
5. **Poussez** votre branche et ouvrez une Pull Request vers `master`.

## 4. Relecture et merge

* Chaque PR doit être révisée par au moins un mainteneur.
* Les tests CI doivent passer (Ubuntu + Windows).
* Aucun secret ne doit apparaître dans le diff (`gitleaks git --redact` propre).
* Le titre de la PR doit suivre la convention de commits.

## 5. Règles de sécurité

* Ne jamais commettre de secrets réels (`.env`, clés API, tokens, mots de passe).
* En cas de doute, utilisez `.env.example` comme référence.
* Pour signaler une vulnérabilité de sécurité, utilisez les
  [Security Advisories GitHub](https://github.com/baccarahmed/securisys/security/advisories)
  et non une issue publique.

## 6. Licence

En contribuant, vous acceptez que vos contributions soient publiées sous
licence MIT, comme le reste du projet.
