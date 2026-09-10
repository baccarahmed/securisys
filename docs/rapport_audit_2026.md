# Rapport d'audit — Securisys-Demo

**Date :** 10/09/2026 · **Chaîne de traitement :** Phase 1 (RLS, TLS, MFA) + Phase 2 (détection, anti-phishing) · **Environnement :** prototype sur jeu de données simulé.

## 1. Synthèse exécutive

Le moteur de détection a signalé 26 événements suspects sur 1032 récemment examinés et en a retenu 26 réellement anormaux (100% des 26 attaques injectées), sans tromperie sur le lot (100% de précision).
Sur 600 courriels analysés, le filtre anti-phishing a bloqué 180 messages et suspendu 0 — rappel de 100% sur les 180 attaques du corpus ; la décision reste explicable terme à terme.
Le duo Isolation Forest (11 alertes) + playbook SIEM (15 alertes complémentaires) constitue le socle de détection : la complémentarité typique d'un SOC (le statistique repère l'inédit, le playbook sécurise le rituel).

## 2. Chiffres clés

| Indicateur | Valeur |
|---|---:|
| Événements d'accès générés (chronique) | 4,645 (dont 18 anomalies) |
| Événements du « lot frais » surveillé | 1,032 |
| Alertes émises (union des étages) | 26 |
| Anomalies réelles du lot / rapportées | 26 / 26 |
| Précision du moteur (lot frais) | 100% |
| Rappel du moteur (lot frais) | 100% |
| Courriels analysés / hameçonnages bloqués | 600 / 180 |
| Suspects mis de côté pour tri humain | 0 |

## 3. Détection d'anomalies en base

Répartition des motifs déclenchés sur le lot frais :

| Motif déclenché | Alerte(s) |
|---|---:|
| dépassement volumétrique | 11 |
| force brute (≥ 5 tentatives) | 3 |
| adresse IP hors réseau | 18 |
| accès à un catalogue classifié | 4 |
| action jamais vue sur la fenêtre saine | 7 |

Répartition des alertes par étage : Isolation Forest **11**,
playbook SIEM **15**. L'Isolation Forest excelle sur les
déviations volumétriques et horaires ; le playbook couvre les comportements
« dans les clous » (catalogue classifié, force brute, action inédite) que la
statistique seule ne peut, par construction, isoler (voir la synthèse du
projet).

## 4. Anti-phishing

Le filtre « bag-of-words probabiliste » (TF-IDF + régression logistique) a
examiné 600 messages :
- blocage direct : 180 ;
- suspension pour examen humain : 0.
- rappel sur les attaques réelles : 100% des 180 injectées

La décision demeure transparente : les termes qui poussent vers une
étiquette sont affichés (ex. « http », « mot passe », « cliquez »).

## 5. Recommandations priorisées

- **1. Renforcer le contrôle des exports de masse.** Déclencher une alerte dès qu'un volume dépasse 5 écarts-types (MAD) de sa médiane d'action — le comportement des exports doit pouvoir être atténué avant le départ de l'administrateur.
- **2. Cadrer les accès réseau et les horaires.** Restreindre l'accès aux plages internes, surveiller les connexions nocturnes et les week-ends — le vecteur d'exfiltration n° 1 du jeu de données (dumps 2-4 h du matin).
- **3. Appliquer la politique RLS sur les catalogues sensibles.** La classification des documents (déjà testée en Phase 1) doit devenir la barrière de premier rang : un accès transversal à « documents_secrets » est refusé par la base, en amont du détecteur.
- **4. Déployer le second facteur d'authentification.** Le MFA TOTP (Phase 1) neutralise le rejeu d'un mot de passe périmé — y compris le scénario « force brute réussie » du corpus.
- **5. Filtrer et analyser les courriels entrants.** Maintenir le filtre TF-IDF + régression logistique en tête de file, adapter les gabarits de vigilance à chaque nouvelle campagne observée.

## 6. Limites et hypothèses

- Jeu de données **entièrement simulé** : les indicateurs ci-dessus quantifient
  des capacités de la chaîne, pas une maturité face à un trafic réel.
- Le détecteur est non supervisé mais ses seuils de playbook dépendent de la
  **fenêtre de référence** (90 jours sains) : toute dérive durable du trafic
  oblige à ré-entraîner.
- Le filtre anti-phishing s'appuie sur le contenu textuel ; les campagnes
  « drops » (images, pièces jointes) échappent au bag-of-words : c'est un axe
  d'extension évident.

## 7. Note IA (méthode de ce rapport)

Ce texte est produit par **génération de langage par règles (NLG)** : toutes les phrases proviennent de gabarits pilotés par les chiffres observés, aucune intelligence artificielle générative n'est sollicitée (choix libre / open-source / zéro API). Une porte d'injection est prévue pour un LLM local (Ollama) — voir « --moteur llm ».
