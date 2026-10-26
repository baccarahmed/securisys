# Synthèse du projet — Securisys-Demo

*Prototype pédagogique de plateforme de sécurisation d'entreprise —
base de données + messagerie, sous licence libre, zéro dépendance
commerciale, tout le code commenté en français.*

---

## 1. Ce que démontre ce prototype

**Objectif :** prouver, sur machine isolée et en autonomie, qu'il est
possible de monter une « petite entreprise cyber » réaliste avec des outils
libres uniquement : chaque couche sécurité est **mise en œuvre puis
vérifiée**, pas simplement décrite.

| Couche | Module | Démonstration factuelle |
|---|---|---|
| Contrôle d'accès | RLS PostgreSQL | Politique par service, refus des colonnes RH pour un lecteur, journal append-only |
| Confidentialité | TLS base | Connexion `verify-full` réelle (TLS 1.3), CA factice refusée |
| Authentification | MFA TOTP | Accès admin bloqué sans code à 6 chiffres valide, QR scannable |
| Détection | Isolation Forest + playbook SIEM | 26/26 attaques d'un lot inédit signalées, 0 faux positif |
| Anti-phishing | TF-IDF + régression logistique | 100 % de rappel sur le corpus, verdicts explicables |
| Restitution | Streamlit + NLG (+ Ollama optionnel) | Tableau de bord et rapport d'audit générés en français |
| Vérification | pytest (181 tests, 1 ignoré) + rejeu 1 commande | Non-régression des 3 phases, y compris sans base |
| Bouclage SIEM | RLS `security_events` | Les alertes du SOC écrivent le journal append-only, relu par l'observateur |
| Lecture SIEM | `lecture_siem.py` + onglet dashboard | Relecture (app_observateur), distribution type × gravité, frise |
| Temps réel | `planificateur.py` (Task Scheduler/cron) | Cycle quotidien d'INFÉRENCE seul, journalisé, tâche Windows créable |
| Playbook multi-fenêtre | `combiner_playbooks.py` | Références 7/30 j fusionnées AU SENS STRICT (dérive lente) |
| Anti-phishing durci | `regles_domaines.py` | Signal URL/domaine (typosquat, TLD rares) — 0 faux positif |
| CI | `.github/workflows/ci.yml` | pytest + rejeu (Linux×Windows), intégration Docker, cycle quotidien |

---

## 2. Architecture

```
securisys-demo/
├── docker-compose.yml            Contexte PostgreSQL 17 + init + TLS
├── database/                     Phase 1 : RLS, seed, TLS, journal
│   ├── alertes_siem.py           Bouclage : anomalies détectées → journal RLS
│   └── lecture_siem.py           Relecture par l'observateur (moindre privilège)
├── email_security/               Phase 2 : messages + classifieur + spam
│   └── phishing_classifier/regles_domaines.py   Signal URL/domaine hybride
├── auth/                         Phase 1 : MFA TOTP
├── ai_modules/anomaly_detection/ Phase 2 : simulateur, features, playbook,
│   │                             train IForest, détection temps réel
│   └── combiner_playbooks.py     Fusion STRICTE des références multi-fenêtres
├── dashboard/app.py              Phase 3 : Streamlit (+ onglet journal SIEM)
├── rapport_ia/generer_rapport.py Phase 3 : rapport d'audit NLG
├── rapport_ia/moteur_llm.py      Phase 3 : porte d'injection LLM local (Ollama)
├── tests/                        Suite pytest (181 tests, 1 ignoré, aucune base requise)
├── scripts/rejouer_demo.py       Rejeu de bout en bout (Windows ET `make`)
├── scripts/planificateur.py      Cycle quotidien d'inférence (journalisé)
├── .github/workflows/ci.yml      CI : qualité, intégration Docker, cycle
├── Makefile                      Targets (test, demo, demo-bd, siem, cycle…)
├── pytest.ini                    pythonpath + filtres de warnings
└── docs/                         Documentation de bout en bout
```

Toutes les phases se vérifient **indépendamment** (de l'interface de
commande), conformément au cahier des charges « chaque module testable ».

### Chaîne de démonstration complète

```bash
# Phase 1 — base
docker compose up -d
python database/seed_data.py --reset          # schéma + RLS + données
python auth/mfa_totp.py --init                # secret TOTP + QR
python auth/mfa_totp.py --guard               # connexion admin ? TOTP

# Phase 2 — détection
python ai_modules/anomaly_detection/simulate_db_logs.py
python ai_modules/anomaly_detection/train_isolation_forest.py
python ai_modules/anomaly_detection/detect_anomalies.py
python email_security/simulate_emails.py
python email_security/phishing_classifier/train_model.py
python email_security/phishing_classifier/predict.py --text "..."

# Phase 3 — restitution
streamlit run dashboard/app.py
python rapport_ia/generer_rapport.py                # NLG par défaut
python rapport_ia/generer_rapport.py --moteur auto  # avec Ollama si présent

# Phase 3 bis — tests & rejeu
python scripts/rejouer_demo.py --avec-bd            # toute la chaîne
python scripts/rejouer_demo.py --tests              # + suite pytest
python -m pytest                                    # ou directement
make demo-bd                                        # idem (si GNU make)

# Pistes d'évolution — SOC en conditions réelles
python database/lecture_siem.py --comptes           # lecture du journal (observateur)
python scripts/planificateur.py                     # cycle quotidien d'inférence
python scripts/planificateur.py --creer-tache       # tâche Windows quotidienne 06:00
python ai_modules/anomaly_detection/train_isolation_forest.py --fenetres 7,30
git push                                            # déclenche la CI (.github/workflows)
```

---

## 3. Découvertes et pièges réels (ce que la validation a appris)

1. **RLS : un INSERT nécessite aussi le privilège SELECT.** La politique
   « journal toute insertion admissible » ne tenait pas sans une autorisation
   explicite. Voir `database/access_control.sql` (commentaires).

2. **`INSERT ... RETURNING` et RLS ne cohabitent pas pour la lecture de la
   ligne créée.** Faute de politique SELECT, PostgreSQL renvoie une erreur —
   le journal se remplit donc *sans* RETURNING, confirmé par la relecture
   par le rôle observateur.

3. **Le port 5433 était pris par un PostgreSQL local Windows.** Le démon
   tourne sur **55432** ; toute la documentation et les utilitaires s'y
   réfèrent uniformément.

4. **TLS en conteneur : penser à la clé `chmod 600` et au `command` du
   service.** Sans cela, le serveur refuse de démarrer la même image ;
   validé au redémarrage réel du conteneur.

5. **Windows/MSYS torpillait la PKI** (`OPENSSL_CONF` pointant vers un
   fichier absent, mangling des chemins) : corrigé dans `docker/gen_certs.sh`
   et documenté (`docs/connexion-tls-bd.md`).

6. **Isolation Forest est un détecteur de MASSE.** Seul, il isole les
   déviations volumétriques/horaires/IP mais reste sourd aux attaques
   « dans les clous » (SELECT massif étiqueté SELECT, lecture d'un
   catalogue classifié en journée). La solution SOC réaliste : **jumeler
   le statistique à un playbook de règles** dont les seuils sont appris sur
   une fenêtre saine — résultat : 100 % / 100 % sur un lot inédit. Limite
   documentée dans le code et le rapport.

7. **Le filtrage « bag-of-words » est transparent.** Chaque verdict
   anti-phishing s'accompagne des termes votants (`http`, `mot passe`,
   `cliquez`) : c'est voulu — un filtre boîte noire n'expliquerait pas une
   décision lors d'un litige.

8. **La console Windows veut du cp1252, le code parle UTF-8.** Chaque
   module reconfigure `stdout` et se contente d'afficher les accents — sans
   crash (piège rencontré pendant la Phase 1, corrigé partout).

---

## 4. Limites revendiquées (honnêteté intellectuelle)

- **Données simulées** : indicateurs de *capacité de la chaîne*, pas de
  maturité sur trafic réel.
- Le playbook SIEM dépend de la fenêtre de référence ; une dérive lente du
  trafic appelle le ré-entraînement. L'option `--fenetres 7,30` fusionne
  plusieurs horizons au sens strict (combiner_playbooks.py) pour y résister.
- Le filtre anti-phishing reste muet sur les pièces jointes « drops » et les
  images ; le signal domaine (regles_domaines.py) couvre les URL mais un
  hameçonnage sans lien (13/180 ≈ 7 % du corpus) ne passe que par les mots.
- Le « résumé IA » est par défaut de la **génération par règles (NLG)** :
  choix de sobriété open-source/free-gratis. Un moteur **LLM local (Ollama)**
  est disponible en option (`--moteur llm/auto`), branché uniquement sur des
  **agrégats** (jamais de donnée brute) — le calcul reste 100 % local.
- MFA : le secret vit dans un fichier local (démonstration). En production :
  coffre-fort ou variable d'environnement.
- Le bouclage SIEM (`alertes_siem.py` / `lecture_siem.py`) suppose une base
  vivante : démarrer Docker et rejouer `seed_data.py --reset` avant la
  lecture. La tâche Windows créée par `planificateur.py --creer-tache`
  s'y exécute chaque nuit à 06:00.

---

## 5. Nouvelle piste d'évolution (au-delà de la démo)

Les cinq pistes précédentes (rejeu tests, journal SIEM, multi-fenêtre,
LLM, CI) sont désormais DANS le dépôt. Les suivantes, par ordre :
1. **OCR des pièces jointes et images** (tesseract/ecto) branché sur le
   signal domaine des URL qu'on y découvrirait.
2. **WHOIS / âge de domaine** (requêtes autoritatives usuelles) pour dater
   une URL récente — gros indicateur de fraîcheur d'une menace.
3. **SIEM viewer enrichi** : timeline inter-active, filtres par gravité,
   réponses SOC (ticket fermé) — impossible sans un vrai workflow, la
   lecture RLS est déjà démontrée.
4. **Rétro-action sur le réseau** : règles de refus TCP (iptables/nftables,
   generation de règles) quand une `ALERTE_ANOMALIE` de gravité 5 est
   lue par l'observateur — le passage à l'action, au-delà de l'alerte.
5. **Certification de la chaîne** : signatures SHA-256 des artefacts et
   chaîne de confiance jusqu'à la CI.