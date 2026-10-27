#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
simulate_emails.py — Générateur de corpus de courriels internes
================================================================
Plateforme de sécurisation d'entreprise — Prototype
Phase 2, Étape 7.

Objectif : produire un corpus d'entraînement réaliste pour le
classifieur anti-phishing : des messages LÉGITIMES (réunion, note de
frais, rapport, RH) et des messages de PHISHING (urgence, faux lien,
pression, faute volontaire), parfaitement annoncés par la colonne
« label_phishing » (1 = hameçonnage).

Libre de toute dépendance (aucune base ni modèle requis) : le corpus
alimentera ensuite « train_model.py ».

USAGE :
  python simulate_emails.py
  python simulate_emails.py --legitimes 420 --phishing 180 --seed 42
  python simulate_emails.py --output chemin.csv
"""

from __future__ import annotations

import argparse
import os
import random
import sys

import pandas as pd

EMPLOYES = [
    "claire.moreau@entreprise-demo.fr", "thomas.lefevre@entreprise-demo.fr",
    "amine.ben-salah@entreprise-demo.fr", "lea.durand@entreprise-demo.fr",
    "hugo.martel@entreprise-demo.fr", "sofia.ricci@entreprise-demo.fr",
    "nadia.khayat@entreprise-demo.fr",
]
ADRESSES_INTERNES = ["rh@entreprise-demo.fr", "pilotage@entreprise-demo.fr",
                     "informatique@entreprise-demo.fr", "standard@entreprise-demo.fr",
                     "direction@entreprise-demo.fr"]

# ---------------------------------------------------------------------
# Modèles de messages LÉGITIMES : ton posé, contexte métier concret,
# outils internes (intranet, wiki) — rien d'urgent ni de pressant.
# ---------------------------------------------------------------------
LEGITIMES = [
    ("Réunion hebdomadaire équipe {equipe}",
     "Bonjour à tous,\n\nLa réunion habituelle est reconduite {jour} à {heure}. "
     "Ordre du jour : avancement {projet}, points de blocage et questions "
     "diverses. Vous pouvez déposer vos remarques sur le wiki interne avant "
     "{jour}. Merci.\n\n{exp,type=sig}"),
    ("Validation de votre note de frais N° {numsupp}",
     "Bonjour,\n\nVotre note de frais N° {numsupp} du {datebr} a été contrôlée. "
     "Le montant de {mont} € est retenu pour paiement en fin de mois. "
     "La fiche est consultable sur l'intranet, rubrique « Notes de frais ».\n\n{exp,type=sig}"),
    ("Rapport financier mensuel — {mois}",
     "Bonjour,{exp}\n\nVous trouverez ci-joint le rapport financier du mois de "
     "{mois} (annexes 1 à {nb}). Le pilotage reste serein ; un point d'attention "
     "est porté sur la ligne « frais de déplacement ». Nous en reparlons "
     "{vendredi}.\n\n{exp,type=sig}"),
    ("Invitation à la formation « Sécurité des données » (ISO 27001)",
     "Bonjour,\n\nLa formation annuelle « Sécurité des données » se tiendra "
     "{jour} de {creneau}, en salle {salle}. Ordre du jour : gestion des mots "
     "de passe, chiffrement des supports, signalement d'incidents. "
     "Votre présence est souhaitée.\n\n{exp,type=sig}"),
    ("Compte rendu de réunion du {datebr}",
     "Bonjour,\n\nVeuillez trouver ci-joint le compte rendu de la réunion du "
     "{datebr}. Décisions actées : {decision1}, {decision2}. "
     "Prochain point le {vendredi}.\n\n{exp,type=sig}"),
    ("Votre demande de congés {datebr} → {vendredi} est approuvée",
     "Bonjour,\n\nVotre demande de congés du {datebr} au {vendredi} est "
     "approuvée dans le planning partagé. Pensez à définir votre message "
     "d'absence. Bon repos !\n\n{exp,type=sig}"),
    ("Colis enregistré au standard",
     "Bonjour,\n\nUn courrier à votre nom est arrivé au standard mardi. Il "
     "vous attend au service courrier, bureau 14, entre 9 heures et 16 heures.\n\n{exp,type=sig}"),
    ("Veille concurrence — semaine {sem}",
     "Bonjour,\n\nL'article de veille de la semaine {sem} est disponible sur le "
     "wiki interne (rubrique Veille). Au programme : {decision1}. "
     "Nous pourrons en discuter lors de la prochaine réunion.\n\n{exp,type=sig}"),
    ("Point d'avancement projet {projet}",
     "Bonjour,\n\nLe point hebdomadaire du projet {projet} est confirmé "
     "{jour} à {heure}. Merci de mettre à jour la fiche projet avant "
     "vendredi. Le reporting mensuel sera consolidé par le pilotage.\n\n{exp,type=sig}"),
    ("Note RH — télétravail et permanence",
     "Bonjour,\n\nRappel : le service est en télétravail alterné. La permanence "
     "de ce jeudi est assurée par l'équipe {equipe}. Toute demande peut être "
     "déposée via l'intranet, rubrique RH.\n\n{exp,type=sig}"),
    ("Village entreprise — sondage interne",
     "Bonjour,\n\nUn sondage est ouvert sur l'intranet pour choisir la date et "
     "la formule du prochain village entreprise. Merci de répondre avant le "
     "{vendredi}. Les résultats seront publiés la semaine suivante.\n\n{exp,type=sig}"),
    ("Mise à jour du règlement intérieur",
     "Bonjour,\n\nLe règlement intérieur a été mis à jour (version {mois}). "
     "Il est consultable dans l'espace documents de l'intranet. Les évolutions "
     "concernent principalement les modalités de badgeage.\n\n{exp,type=sig}"),
    ("Demande de documents — dossier d'embauche",
     "Bonjour,\n\nPour finaliser le dossier d'embauche de la nouvelle arrivante "
     "{equipe}, merci de transmettre votre attestation {decision1} en salle RH "
     "ou via la messagerie interne. Merci d'avance.\n\n{exp,type=sig}"),
    ("Menu de la cantine — semaine {sem}",
     "Bonjour,\n\nLe menu de la semaine {sem} est en ligne sur l'intranet. "
     "Pensez à réserver avant {jour} 12 h pour éviter toute rupture.\n\n{exp,type=sig}"),
    ("Badges et photos — campagne annuelle",
     "Bonjour,\n\nLa campagne annuelle de renouvellement des badges aura lieu "
     "{jour} de {creneau} au hall d'entrée. Munissez-vous d'une pièce "
     "d'identité.\n\n{exp,type=sig}"),
]

# ---------------------------------------------------------------------
# Modèles de PHISHING : urgence, menace légère, faux lien, pression à
# l'action, fautes ou anglicismes. Parfois sans expéditeur de l'entreprise.
# ---------------------------------------------------------------------
PHISHINGS = [
    ("Votre compte va être suspendu",
     "Bonjour,\n\nDes opérations inhabituelles ont été détectées sur votre "
     "compte de messagerie. Si vous ne répondez pas dans les 24 heures, votre "
     "accès sera bloqué.\n\nConfirmez immédiatement vos identifiants : "
     "https://securisation-login.xyz/verification\n\n{exp,type=alerte}"),
    ("Votre mot de passe expire ce soir",
     "Bonjour,\n\nVotre mot de passe arrive à expiration. Pensez à le "
     "renouveler maintenant : https://login-secure-entreprise-demo.fr/renouveller\n\n"
     "Toute attente excessive entraînera la fermeture de votre boîte.\n\n"
     "Support technique"),
    ("Colis en attente — frais de douane",
     "Bonjour,\n\nVotre colis est bloqué en douane en raison d'un solde de "
     "{mont} € de frais. Réglez le montant pour débloquer la livraison : "
     "http://suivi-colis-express.top/paiement\n\nBureau des litiges"),
    ("Facture impayée de {mont} €",
     "Bonjour,\n\nVotre facture de {mont} € reste impayée depuis {datebr}. "
     "Une procédure de recouvrement va être engagée chez notre avocat, sauf "
     "paiement avant {jour}.\n\nPièce jointe (documents) : "
     "http://factures-recouvrement.net/consultation\n\nService comptabilité"),
    ("Vous avez gagné une carte cadeau de {mont} €",
     "Bonjour,\n\nFélicitations ! Vous figurez parmi les 10 gagnants du tirage "
     "trimestriel et remportez une carte cadeau de {mont} €.\n\nRetirez-la "
     "vite : http://reward-finances-magic.buzz/retrait\n\nBureau des cadeaux"),
    ("Paiement urgent d'un fournisseur",
     "Bonjour,\n\nJe suis au téléphone avec notre fournisseur {projet} : pour "
     "boucler ce dossier avant vendredi, merci de valider le virement de "
     "{mont} € à son compte sous 2 heures. Je compte sur votre discrétion.\n\n"
     "Directrice Générale [message envoyé depuis l'extérieur, répondu depuis "
     "comptes-paiements@entreprise-demo.com]"),
    ("Réinitialisation de votre mot de passe — action requise",
     "Bonjour,\n\nNotre équipe IS doit réinitialiser votre mot de passe suite "
     "à la dernière mise à jour sécurité. Merci de confirmer votre identifiant "
     "et votre ancien mot de passe : https://admi-securite-company.com/mdp\n\n"
     "Helpdesk Informatique"),
    ("Virement à confirmer (paiement fournisseur)",
     "Chers collègues,\n\nUn virement de {mont} € vers le fournisseur "
     "{projet} nécessite votre confirmation immédiate. Ouvrez la pièce jointe "
     "et suivez les instructions : http://virements-fraude-ok.top/action\n\n"
     "La Direction"),
    ("Prime exceptionnelle — formulaire",
     "Bonjour,\n\nVous êtes éligible à une prime exceptionnelle de {mont} €. "
     "Il vous suffit de remplir ce formulaire avant {jour} : "
     "https://primes-demo-douane.xyz/formulaire\n\nRessources Humaines [interne?]"),
    ("Une pièce jointe pour votre candidature",
     "Bonjour,\n\nMerci d'avoir postulé. Veuillez trouivé ci-joint le contrat "
     "et renvoyer signé dans les meilleurs délais via ce lien sécurisé :\n"
     "https://recrutement-securise-app.eu/contrat\n\nService Recrutement, "
     "poste CDI {projet}"),
    ("Votre boîte de stockage est saturée",
     "Bonjour,\n\nVotre espace de stockage est saturé à 98 %. Si vous ne "
     "procédez pas au nettoyage, vos fichiers seront archivés à partir de "
     "{vendredi}.\n\nVoici le lien d'analyse : http://storage-alerte-cloud.info/nettoyer\n\n"
     "Administrateur"),
    ("Mise à niveau de votre abonnement",
     "Bonjour,\n\nVotre abonnement arrive à échéance et sera renouvelé par "
     "prélèvement automatique. Pour consulter et modifier, cliqez : "
     "http://abonnement-maj-auto.ws/maj\n\nL'équipe Abonnements"),
    ("Connexion suspecte détectée — vérifiez",
     "Hi,\n\nSomeone just logged into your account from a new device. If this "
     "was not you, verify your credentials now: https://login-account-verif.us/check\n\n"
     "Account Safety Team"),
    ("Carte de Seine-Saint — coupure",
     "Bonjour,\n\nVotre carte de service risque d'être suspendue. "
     "Vous avez jusqu'à {jour} pour renseigner vos informations : "
     "http://securisation-badges-entreprise.top/carte\n\nCentre de gestion des accès"),
    ("Cotisation mutuelle — solde à régulariser",
     "Bonjour,\n\nLe relevé de votre mutuelle fait apparaître un solde de "
     "{mont} €. Règlement sous peine de suspension des remboursements : "
     "https://mutuelle-remboursement-reel.fr/solde\n\nMutuelle des entreprises"),
]

# Vocabulaire d'embellissement pour varier les messages.
ADJECTIFS = ["rapide", "simple", "sans douleur", "sécurisé", "en un clic"]
NOMS = ["Le Chef du service", "La direction", "L'équipe informatique",
        "Le responsable paie", "L'administrateur réseau"]
SAVANTS = ["Cordialement", "Bien à vous", "Respectueusement", "Merci d'avance"]
MOIS = ["janvier", "février", "mars", "avril", "mai", "juin", "juillet",
        "août", "septembre", "octobre", "novembre", "décembre"]
EQUIPES = ["Comptabilité", "Achats", "Support", "Développement", "RH", "Juridique"]


def _forme(msg: str, exp: str) -> str:
    """Répand les variables de gabarit, y compris la signature {exp,type=}."""
    alco = random.choice(SAVANTS)
    msg = msg.replace("{equipe}", random.choice(EQUIPES))
    msg = msg.replace("{jour}", random.choice(["lundi", "mardi", "mercredi",
                                               "jeudi", "vendredi"]))
    msg = msg.replace("{heure}", f"{random.randint(9, 17)} h 30")
    msg = msg.replace("{projet}", random.choice(["PRJ-2026", "PRJ-1042", "DIGITAL-X",
                                                 "CORE-7", "NOVA"]))
    msg = msg.replace("{datebr}", f"{random.randint(1, 28)}/{random.randint(5, 8)}/2026")
    msg = msg.replace("{vendredi}", f"{random.randint(1, 28)}/{random.randint(5, 8)}/2026")
    msg = msg.replace("{mois}", random.choice(MOIS))
    msg = msg.replace("{sem}", str(random.randint(14, 42)))
    msg = msg.replace("{numsupp}", f"NF-{random.randint(1000, 9999)}")
    msg = msg.replace("{mont}", f"{random.randint(40, 9000)}")
    msg = msg.replace("{nb}", str(random.randint(3, 9)))
    msg = msg.replace("{creneau}", f"{random.randint(9, 14)} h à "
                                   f"{random.randint(15, 18)} h")
    msg = msg.replace("{salle}", f"Salle {random.choice(['B','C','D'])}-"
                                 f"{random.randint(1, 30)}")
    msg = msg.replace("{decision1}", random.choice(
        ["la relance des Achats", "la revue des postes", "la mise à jour du "
         "plan de test", "le chiffrage de la refonte"]))
    msg = msg.replace("{decision2}", random.choice(
        ["le suivi KPI mensuel", "la nomination d'un référent", "le planning "
         "prévisionnel", "la revue de la documentation"]))
    msg = msg.replace("{exp,type=sig}", f"\n{exp}")
    msg = msg.replace("{exp,type=alerte}", f"\n{random.choice(NOMS)}, "
                                           f"service des alertes")
    msg = msg.replace("{exp}", "")
    return msg


def generer(avertissement_label: int, exp: str) -> tuple[str, str, str, str]:
    """
    Fabrique (expediteur, sujet, corps, texte) pour une étiquette donnée.

    avertissement_label : 0 légitime, 1 hameçonnage.
    """
    if avertissement_label == 0:
        sujet_template, corps_template = random.choice(LEGITIMES)
    else:
        sujet_template, corps_template = random.choice(PHISHINGS)
    sujet = _forme(sujet_template, exp)
    corps = _forme(corps_template, exp).strip()
    sujet = sujet.replace("{exp,type=}", "")
    dest = random.choice(EMPLOYES)
    texte = f"{sujet} SEP {corps}"
    return exp, dest, sujet, corps, texte


def parser() -> argparse.Namespace:
    p = argparse.ArgumentParser(description=__doc__.splitlines()[2])
    p.add_argument("--legitimes", type=int, default=420,
                   help="Nombre de courriels légitimes (défaut : 420).")
    p.add_argument("--phishing", type=int, default=180,
                   help="Nombre de courriels de hameçonnage (défaut : 180).")
    p.add_argument("--seed", type=int, default=42,
                   help="Graine aléatoire pour la reproductibilité.")
    p.add_argument("--output", default=None,
                   help="Chemin CSV de sortie (défaut : data/emails_2026.csv).")
    return p.parse_args()


def main() -> None:
    try:
        sys.stdout.reconfigure(encoding="utf-8")
        sys.stderr.reconfigure(encoding="utf-8")
    except (AttributeError, ValueError):
        pass

    args = parser()
    random.seed(args.seed)

    lignes = []
    curseur = 1
    for _ in range(args.legitimes):
        exp = random.choice(EMPLOYES)
        exp, cible, sujet, corps, texte = generer(0, exp)
        lignes.append({"id": curseur, "expediteur": exp, "destinataire": cible,
                       "sujet": sujet, "corps": corps, "texte": texte,
                       "label_phishing": 0})
        curseur += 1
    for _ in range(args.phishing):
        exp = random.choice(EMPLOYES + ADRESSES_INTERNES + [
            "alertes@securisation-presta.online", "support@login-secure-app.xyz"])
        exp, cible, sujet, corps, texte = generer(1, exp)
        lignes.append({"id": curseur, "expediteur": exp, "destinataire": cible,
                       "sujet": sujet, "corps": corps, "texte": texte,
                       "label_phishing": 1})
        curseur += 1

    emails = pd.DataFrame(lignes)
    chemin = args.output or os.path.join(
        os.path.dirname(os.path.abspath(__file__)), "data", "emails_2026.csv")
    os.makedirs(os.path.dirname(chemin), exist_ok=True)
    emails.to_csv(chemin, index=False, encoding="utf-8")

    print(f"Corpus généré : {len(emails)} courriels "
          f"({int((emails['label_phishing'] == 0).sum())} légitimes, "
          f"{int((emails['label_phishing'] == 1).sum())} hameçonnages)")
    print(f"Écrit : {chemin}")
    print("\nExemples LÉGITIMES :")
    for i in emails[emails["label_phishing"] == 0].sample(2, random_state=1).index:
        print(f"  · [{emails.loc[i, 'expediteur']}] {emails.loc[i, 'sujet']}")
    print("Exemples PHISHING  :")
    for i in emails[emails["label_phishing"] == 1].sample(2, random_state=1).index:
        print(f"  · [{emails.loc[i, 'expediteur']}] {emails.loc[i, 'sujet']}")


if __name__ == "__main__":
    main()