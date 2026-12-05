# Problématique — Securisys (projet de stage d'ingénieur, 6 semaines)

## Informations de stage

| Élément | Détail |
|---------|--------|
| **Étudiant** | Baccar Ahmed |
| **Encadrant entreprise** | Aziza Zride |
| **Période** | Du 23/06/2026 au 11/08/2026 |
| **Durée** | 6 semaines (environ 30 jours ouvrés) |
| **Projet** | Securisys — Plateforme de sécurisation d'entreprise |

## Contexte

Une entreprise souhaite se doter d'une plateforme interne de démonstration de cybersécurité pour :
* former ses équipes SOC et administrateurs aux bonnes pratiques de contrôle d'accès,
* montrer concrètement comment fonctionne un journal d'audit inviolable (append-only),
* illustrer la détection d'anomalies sur des logs de base de données,
* sensibiliser aux risques de phishing avec un filtre explicable.

Le prototype **Securisys** existe déjà et prouve que la chaîne fonctionne. L'objectif du stage est de le transformer en un **projet présentable en entreprise** : documenté, durci, déployable et testable.

## Pourquoi ce sujet ?

Dans une entreprise, un outil de sécurité ne se juge pas seulement sur ses fonctionnalités, mais sur :
* sa **robustesse** (pas de mots de passe en dur, secrets gérés proprement),
* son **déploiement** (Docker, TLS, reverse proxy),
* sa **documentation** (architecture, guide d'installation, rapport de stage),
* sa **vérifiabilité** (tests automatisés, CI/CD).

Aujourd'hui, Securisys est un prototype pédagogique avec des limites connues (mots de passe démo, CORS ouvert, pas de rate limiting, pas de reverse proxy). Le stage doit combler cet écart.

## Objectifs du stage (6 semaines)

1. **Documenter** le projet : cahier des charges, architecture, guide de déploiement, plan de rapport.
2. **Durcir** la sécurité : suppression des identifiants par défaut, CORS restreint, rate limiting basique, secrets via variables d'environnement.
3. **Containeriser proprement** : ajouter un reverse proxy (Nginx) avec TLS, ajuster le docker-compose pour un déploiement entreprise.
4. **Qualité** : suite de tests, CI GitHub Actions, couverture.
5. **Livrer un rapport de stage** structuré (introduction, état de l'art, conception, réalisation, tests, conclusion).

## Non-objectifs (ce qui n'est pas fait pendant ce stage)

* Ne pas réécrire le moteur de détection (Isolation Forest, playbook SIEM, anti-phishing) — il fonctionne déjà.
* Ne pas ajouter de vraie base de données utilisateurs en production (le prototype reste sur des données fictives).
* Ne pas mettre en place d'authentification SSO ou LDAP entreprise (hors périmètre 6 semaines).
* Ne pas déployer sur un cloud public (déploiement local/on-premise simulé).

## Livrables attendus

| Livrable | Format | Délai |
|----------|--------|-------|
| Cahier des charges fonctionnel et technique | `docs/stage/CDC.md` | Semaine 1 |
| Document d'architecture (diagrammes, flux) | `docs/stage/ARCHITECTURE.md` | Semaine 2 |
| Guide de déploiement entreprise | `docs/stage/DEPLOYMENT.md` | Semaine 3 |
| Code durci + configuration production | Modifications dans le repo | Semaine 4 |
| Plan détaillé du rapport de stage | `docs/stage/RAPPORT.md` | Semaine 5 |
| Rapport de stage complet + soutenance | Rapport + présentation | Semaine 6 |

## Contraintes

* Durée : **6 semaines** (du 23/06/2026 au 11/08/2026).
* Technologie : le projet existe en Python 3.10+, PostgreSQL 17, FastAPI, Streamlit, Docker.
* Données : 100 % fictives, aucune donnée personnelle réelle.
* Environnement cible : serveur Linux local ou machine virtuelle entreprise, pas de cloud imposé.

## Critères de succès

* Le projet se lance en une commande (`docker compose up` + `make demo`).
* Aucun mot de passe par défaut n'est en dur dans le code source.
* L'API est protégée par un reverse proxy TLS et un rate limiting basique.
* La suite de tests passe (181 tests existants + tests d'intégration ajoutés).
* Le rapport de stage est rendu et soutenu avec succès.
