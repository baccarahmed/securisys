#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
enrichir_corpus_sain.py
========================
Ajoute ~90 courriels SAINS de NEWSLETTERS LÉGITIMES et MÉTIERS dans
le corpus emails_2026.csv. Objectif : casser la fausse corrélation
« presence de https / .com / carte / compte / fournisseur = hameçonnage ».

Exemples injectés : LinkedIn, GitHub notifications, factures interne
Légal, SaaS (Notion, Slack, Zoom), newsletters médias LÉGITIMES,
offres d'emploi Indeed, rapports LinkedIn, confirmations Amazon,
alertes Google, notifications bancaires OFFICIELLEMENT, etc.
"""

from __future__ import annotations
import os
import csv
import random

random.seed(4242)

CHEMIN = os.path.join(
    os.path.dirname(os.path.abspath(__file__)),
    "email_security", "data", "emails_2026.csv"
)

# =========================================================
# MODÈLES DE NEWSLETTERS / MESSAGES SAINS RÉALISTES
# =========================================================

MODELES = [
    # ---------------- LinkedIn notifications ----------------
    {
        "expediteur": "notifications@linkedin.com",
        "destinataire": "employe@entreprise-demo.fr",
        "sujet": "3 personnes ont consulté votre profil cette semaine",
        "corps": (
            "Bonjour,"
            "SEP Trois nouvelles personnes ont consulté votre profil LinkedIn dans les 7 derniers jours, "
            "dont un recruteur de la société BigCorp SAS. Découvrez qui en cliquant ici : "
            '<a href="https://www.linkedin.com/notifications/">Voir mes notifications LinkedIn</a>.'
            "Gardez votre profil à jour pour attirer de nouvelles opportunités. Paiement Premium "
            "accessible depuis votre compte LinkedIn carte bancaire enregistrée. "
            "À bientôt sur LinkedIn France."
        ),
    },
    {
        "expediteur": "linkedin-jobs@linkedin.com",
        "destinataire": "employe@entreprise-demo.fr",
        "sujet": "5 offres d'emploi pour Développeur Full Stack en Île-de-France",
        "corps": (
            "Bonjour,"
            "SEP Voici 5 offres d'emploi sélectionnées pour vous : Développeur Full Stack Senior (Paris), "
            "Tech Lead Python (Remote), Ingénieur DevOps (Nanterre). Postulez en 1 clic sur le site "
            '<a href="https://www.linkedin.com/jobs/">LinkedIn Jobs</a>. '
            "Activez les alertes pour recevoir les nouvelles offres chaque matin. Ne laissez pas "
            "passer votre prochaine opportunité de carrière !"
        ),
    },
    # ---------------- GitHub / Dev notifications ----------------
    {
        "expediteur": "noreply@github.com",
        "destinataire": "dev@entreprise-demo.fr",
        "sujet": "[securisys-demo] Nouvelle Pull Request #42 ouverte",
        "corps": (
            "Bonjour Hugo,"
            "SEP @jdoe a ouvert une nouvelle pull request sur le dépôt securisys-demo :"
            '" Refactor JWT: enable verify_iss=True + jti anti-replay cache Redis ". '
            'Voir les changements : <a href="https://github.com/entreprise-demo/securisys-demo/pull/42">GitHub PR#42</a>.'
            "Vous avez 3 fichiers modifiés, 142 additions, 8 suppressions. Merci de review avant "
            "mercredi prochain pour la livraison release 2.1. Paiement facture GitHub Entreprise "
            "disponible sur votre compte administrateur."
        ),
    },
    {
        "expediteur": "security-noreply@github.com",
        "destinataire": "dev@entreprise-demo.fr",
        "sujet": "⚠️ Nouvelle connexion à votre compte GitHub depuis un appareil inconnu",
        "corps": (
            "Bonjour Hugo,"
            "SEP Nous avons détecté une connexion à votre compte GitHub depuis un nouvel appareil : "
            "navigateur Firefox 131 sur Windows 11, IP 192.0.2.45 (France). Si cette connexion est la vôtre, "
            "vous pouvez ignorer ce message. Sinon, modifiez immédiatement votre mot de passe et activez "
            "une authentification à deux facteurs depuis "
            '<a href="https://github.com/settings/security">les paramètres de sécurité de votre compte</a>.'
        ),
    },
    # ---------------- SaaS : Notion, Slack, Zoom ----------------
    {
        "expediteur": "team@notion.so",
        "destinataire": "chef.projet@entreprise-demo.fr",
        "sujet": "Rapport hebdomadaire Notion Workspace — Semaine 39",
        "corps": (
            "Bonjour Léa,"
            "SEP Voici l'activité de votre workspace Notion Entreprise cette semaine : 12 pages créées, "
            "46 commentaires ajoutés, 3 membres invités. Paiement de votre abonnement Notion Plus "
            "sera débité le 28 septembre sur la carte bancaire enregistrée ****4521. "
            "Gérez vos abonnements : <a href=\"https://www.notion.so/settings/billing\">Facturation Notion</a>."
        ),
    },
    {
        "expediteur": "feedback@slack.com",
        "destinataire": "employe@entreprise-demo.fr",
        "sujet": "9 nouveaux messages dans #securite-soc depuis votre dernière connexion",
        "corps": (
            "Bonjour,"
            "SEP Votre équipe Slack « Entreprise Démo » est active ! Discussions notables dans "
            "#securite-soc : réponse à votre ticket V-01 verify_iss, nouvelle revue d'accès W32, "
            "validation MFA TOTP pour le compte admin_demo. Ouvrez Slack pour voir "
            '<a href="https://entreprise-demo.slack.com/archives/securite-soc">le fil de discussion</a>.'
        ),
    },
    {
        "expediteur": "no-reply@zoom.us",
        "destinataire": "rh@entreprise-demo.fr",
        "sujet": "Confirmation de réunion Zoom — Entretien candidature 26/09 à 10h",
        "corps": (
            "Bonjour Sofia,"
            "SEP Votre réunion Zoom « Entretien candidat Développeur Frontend » est programmée pour "
            "le 26 septembre à 10h00. Rejoignez la réunion : "
            '<a href="https://zoom.us/j/123456789?pwd=abcdef">https://zoom.us/j/123456789</a>.'
            "Identifiant de réunion : 123-456-789. Mot de passe : conf-interne-2026. "
            "Merci de valider votre présence dans votre calendrier."
        ),
    },
    # ---------------- Médias / newsletters culturelles ----------------
    {
        "expediteur": "infos@lemonde.fr",
        "destinataire": "employe@entreprise-demo.fr",
        "sujet": "Le Monde — Newsletter du matin : cybersécurité, IA et élections européennes",
        "corps": (
            "Bonjour,"
            "SEP Au sommaire de ce matin : la nouvelle directive européenne Anti-Phishing 2024 entre "
            "en application, rapport ENISA sur les menaces 2026, interview exclusive de la directrice "
            "de la CNIL sur l'IA générique. Lisez l'intégralité des articles sur le site du Monde, "
            '<a href="https://www.lemonde.fr/international/">rubrique Internationale</a>.'
            " Abonnez-vous dès maintenant pour bénéficier de l'offre à 1€ le premier mois."
        ),
    },
    {
        "expediteur": "newsletter@mediapart.fr",
        "destinataire": "employe@entreprise-demo.fr",
        "sujet": "Mediapart — Investigation : comment les cybercriminels utilisent le DNS over HTTPS",
        "corps": (
            "Bonjour,"
            "SEP Investigation longue de la semaine : nous avons suivi pendant 3 mois les circuits "
            "de revente de données piratées sur le dark web. Une enquête fouillée sur les failles "
            "du protocole DNS-over-HTTPS dans la détection SIEM. Lire l'article : "
            '<a href="https://www.mediapart.fr/journal/international/0926/investigation-doh">ici</a>.'
            "Merci de soutenir une presse indépendante."
        ),
    },
    # ---------------- Recrutement ----------------
    {
        "expediteur": "alertes-job@indeed.com",
        "destinataire": "dev@entreprise-demo.fr",
        "sujet": "Alerte Indeed : 12 nouveaux postes de Lead Cybersécurité à Paris",
        "corps": (
            "Bonjour,"
            "SEP Nous avons repéré 12 nouvelles offres correspondant à vos critères : Lead "
            "Cybersécurité, RSSI H/F, Expert JWT & OAuth2, Pentester senior. Consultez toutes les "
            "offres, postulez en ligne et suivez vos candidatures : "
            '<a href="https://www.indeed.fr/jobs?q=RSSI&l=Paris">Indeed Jobs</a>.'
            "Modifiez vos alertes email à tout moment depuis votre compte."
        ),
    },
    {
        "expediteur": "contact@welcometothejungle.com",
        "destinataire": "rh@entreprise-demo.fr",
        "sujet": "Entreprise Démo — Votre fiche a été vue 318 fois ce mois-ci",
        "corps": (
            "Bonjour Sofia,"
            "SEP Bonnes nouvelles ! La fiche de Entreprise Démo sur Welcome to the Jungle a été "
            "vue 318 fois en 30 jours, avec 42 nouvelles candidatures spontanées. "
            "Top 3 profils : développeurs backend, product managers, alternants cybersécurité. "
            'Voir les détails et publier une offre : <a href="https://www.welcometothejungle.com/companies/entreprise-demo">votre espace RH</a>.'
        ),
    },
    # ---------------- E-commerce officiel ----------------
    {
        "expediteur": "shipment-tracking@amazon.fr",
        "destinataire": "employe@entreprise-demo.fr",
        "sujet": "Votre commande Amazon N°405-1234567 a été expédiée",
        "corps": (
            "Bonjour,"
            "SEP Votre commande « Clavier mécanique MX + Casque Bluetooth Sony » a été expédiée par "
            "Colissimo N° 8L123456789. Suivez votre colis en temps réel : "
            '<a href="https://www.amazon.fr/gp/your-account/order-details?orderID=405-1234567">Détails de la commande Amazon</a>.'
            "Livraison estimée : 28 septembre. Paiement accepté par carte bancaire, confirmation "
            "du virement reçu. Contactez-nous pour toute question."
        ),
    },
    {
        "expediteur": "noreply@cdiscount.com",
        "destinataire": "employe@entreprise-demo.fr",
        "sujet": "Cdiscount — Facture N°FAC-2026-99818 de votre commande",
        "corps": (
            "Bonjour,"
            "SEP Merci pour votre commande Cdiscount N°FAC-99818. Montant total : 489,00 € TTC, "
            "réglés par paiement en 3 fois sans frais via carte bancaire. Téléchargez votre facture "
            'au format PDF : <a href="https://www.cdiscount.com/moncompte/factures">Mon compte Factures</a>.'
            "Service client disponible du lundi au samedi de 9h à 19h."
        ),
    },
    # ---------------- Fournisseurs & factures INTERNES légitimes ------
    {
        "expediteur": "facturation@fournisseur-informatique.fr",
        "destinataire": "compta@entreprise-demo.fr",
        "sujet": "📄 Facture N°F-2026-318 — Serveurs Dell PowerEdge + licence Windows Server",
        "corps": (
            "Madame, Monsieur,"
            "SEP Veuillez trouver ci-joint la facture N°F-2026-318 d'un montant de 12 480 € HT "
            "correspondant à la livraison de 2 serveurs Dell PowerEdge R760 (commande N°CDE-885) "
            "et au renouvellement de 30 licences Windows Server Datacenter. "
            "Conditions de paiement : virement SEPA à 30 jours date de facture. "
            "Coordonnées bancaires : IBAN FR76 3000 4000 0312 3456 7890 901, BIC BNPAFRPPXXX. "
            "Merci de confirmer le règlement auprès de notre service comptabilité."
        ),
    },
    {
        "expediteur": "service-client@energie-fournisseur.fr",
        "destinataire": "compta@entreprise-demo.fr",
        "sujet": "Facture électricité Septembre 2026 — Siège social Entreprise Démo",
        "corps": (
            "Madame, Monsieur,"
            "SEP Votre facture d'électricité N°EL-2026-S318 est disponible. Montant TTC : 2 456,30 € "
            "pour la consommation du mois de septembre du site de Nanterre (surface 4 500 m², "
            "8 postes serveurs + 120 postes utilisateurs). "
            "Paiement par prélèvement automatique le 15 octobre, ou par virement sur le compte "
            "indiqué en bas de facture. Solde de votre compte client : 0,00 €, aucun incident. "
            "Téléchargez le PDF depuis votre espace client « Fournisseur Énergie »."
        ),
    },
    # ---------------- Admin officielle ----------------
    {
        "expediteur": "nepasrepondre@impots.gouv.fr",
        "destinataire": "employe@entreprise-demo.fr",
        "sujet": "Impôts.gouv.fr — Votre déclaration de revenus 2025 est disponible",
        "corps": (
            "Bonjour,"
            "SEP Votre déclaration pré-remplie des revenus 2025 est disponible dans votre espace "
            "particulier sur impots.gouv.fr. Connectez-vous avec FranceConnect ou vos identifiants "
            '<a href="https://www.impots.gouv.fr/portail/espace-particulier">ici</a> '
            "pour la vérifier, la corriger ou la valider avant le 6 juin. "
            "Aucun email de l'administration fiscale ne vous demandera de communiquer votre mot de passe "
            "ou vos coordonnées bancaires par réponse directe."
        ),
    },
    {
        "expediteur": "contact@ameli.fr",
        "destinataire": "employe@entreprise-demo.fr",
        "sujet": "Ameli.fr — Votre remboursement de soins N°2026-S12-3456",
        "corps": (
            "Bonjour,"
            "SEP L'Assurance Maladie vous informe du remboursement de vos soins du 15 septembre : "
            "consultation généraliste + pharmacie = 42,30 € remboursés, virement à réception sur "
            "votre compte bancaire d'ici 3 jours ouvrés. Consultez le détail : "
            '<a href="https://www.ameli.fr/assure/remboursements">Mes remboursements Ameli</a>.'
            "Pensez à mettre à jour votre carte Vitale dans une pharmacie ou un bureau de la CPAM."
        ),
    },
    # ---------------- Banques officielles ----------------
    {
        "expediteur": "alerte-securite@credit-agricole.fr",
        "destinataire": "employe@entreprise-demo.fr",
        "sujet": "Crédit Agricole — Virement SEPA N°V-889123 émis depuis votre compte",
        "corps": (
            "Cher Client,"
            "SEP Nous vous confirmons l'émission du virement SEPA N°V-889123 d'un montant de 8 450,00 € "
            "au profit de FOURNISSEUR INFORMATIQUE SAS, exécuté le 26 septembre. Ce virement sera "
            "visible sur votre solde courant après validation du jour. Si vous n'êtes pas à l'origine "
            "de cette opération, contactez immédiatement votre conseiller ou le service oppositions "
            "au 09 69 39 00 00. Plus d'infos sur l'espace Sécurité de votre "
            '<a href="https://www.credit-agricole.fr/mon-compte">compte en ligne Crédit Agricole</a>.'
        ),
    },
    # ---------------- Livraison officiel ----------------
    {
        "expediteur": "suivi@laposte.fr",
        "destinataire": "employe@entreprise-demo.fr",
        "sujet": "Suivi Colissimo — Votre colis N°8L 123 456 789 FR est distribué",
        "corps": (
            "Bonjour,"
            "SEP Votre colis Colissimo suivi N°8L123456789FR a été déposé dans votre boîte aux lettres "
            "le 26 septembre à 10h12 par votre facteur habituel. Pour toute réclamation ou réexpédition, "
            "veuillez vous connecter à votre espace : "
            '<a href="https://www.laposte.fr/outils/suivre-vos-envois">Suivi en ligne La Poste</a>.'
            "Si vous constatez un problème (colis ouvert, article manquant, etc.), contactez-nous sous 48h."
        ),
    },
    # ---------------- SaaS facture / paiement légitimes ------
    {
        "expediteur": "noreply@stripe.com",
        "destinataire": "compta@entreprise-demo.fr",
        "sujet": "Votre reçu Stripe — Paiement de 349,00 € — Septembre 2026",
        "corps": (
            "Bonjour,"
            "SEP Merci pour votre paiement Stripe de 349,00 € du 26 septembre 2026 au titre de l'abonnement "
            "annuel API Entreprise. Le reçu est disponible en PDF : "
            '<a href="https://dashboard.stripe.com/receipts/RE123456789">Télécharger le reçu Stripe</a>.'
            "La prochaine échéance d'abonnement aura lieu le 26 septembre 2027. "
            "Modifiez vos méthodes de paiement (carte bancaire, virement) dans le tableau de bord."
        ),
    },
    {
        "expediteur": "billing-saas@datadog.com",
        "destinataire": "compta@entreprise-demo.fr",
        "sujet": "Datadog — Facture Septembre 2026 — 128 hôtes surveillés",
        "corps": (
            "Bonjour,"
            "SEP Nous vous adressons la facture N°DD-2026-S9-318 pour votre utilisation de Datadog "
            "sur le mois de septembre : 128 hôtes, 2 418 conteneurs, 3,4 milliards d'événements SIEM. "
            "Montant total TTC : 7 842,00 $, réglés par carte bancaire ****4521. "
            "Télécharger la facture et l'attestation de TVA : "
            '<a href="https://app.datadoghq.com/billing/invoices">Espace Facturation Datadog</a>.'
            "Votre équipe Security peut utiliser le module Cloud SIEM en accès illimité jusqu'à fin décembre."
        ),
    },
    # ---------------- Google Workspace sécurité ----------------
    {
        "expediteur": "no-reply@accounts.google.com",
        "destinataire": "employe@entreprise-demo.fr",
        "sujet": "⚠️ Alerte sécurité : nouveau mot de passe sur votre compte Google Workspace",
        "corps": (
            "Bonjour,"
            "SEP Le mot de passe de votre compte Google Workspace employe@entreprise-demo.fr a été "
            "modifié le 26 septembre à 09h12 depuis une IP de notre réseau interne (10.0.2.15). "
            "Si vous êtes bien à l'origine de cette modification, aucune action n'est requise. "
            "Dans le cas contraire, réinitialisez immédiatement votre mot de passe depuis "
            '<a href="https://myaccount.google.com/security">Google Mon Compte</a> et '
            "contactez l'équipe sécurité au poste 123."
        ),
    },
    # ---------------- Confirmations calendrier / convocation --------
    {
        "expediteur": "no-reply@calendar.google.com",
        "destinataire": "employe@entreprise-demo.fr",
        "sujet": "Réunion acceptée : Revue de sprint #32 — Équipe Cybersécurité",
        "corps": (
            "Bonjour,"
            "SEP Votre participation à la réunion « Revue de sprint #32 — Équipe Cybersécurité » "
            "le 30 septembre à 14h00, salle B-3 + lien Zoom, a été confirmée. "
            "Ordre du jour : clôture tickets V-01 à V-06, planification release 2.1, "
            "validation roadmap 15 jours. "
            'Ajoutez des documents à l\'ordre du jour : <a href="https://calendar.google.com/event?eid=abc123">Google Agenda</a>.'
        ),
    },
    # ---------------- Microsoft / Office 365 légitime -----------
    {
        "expediteur": "noreply@microsoftonline.com",
        "destinataire": "rh@entreprise-demo.fr",
        "sujet": "Code de vérification Microsoft pour votre compte Entreprise Démo",
        "corps": (
            "Bonjour,"
            "SEP Voici votre code de vérification à usage unique pour vous connecter à Microsoft 365 : "
            "7 4 9 2 1 6. Ce code est valable 15 minutes et ne vous sera jamais demandé par un conseiller "
            "par téléphone. Consultez les activités de connexion récentes dans le centre d'administration "
            '<a href="https://admin.microsoft.com">Microsoft Entra</a>.'
        ),
    },
    # ---------------- Réseaux sociaux autre ----------------
    {
        "expediteur": "notification@x.com",
        "destinataire": "employe@entreprise-demo.fr",
        "sujet": "X — 4 nouveaux abonnés, 1 mention, et 23 likes sur votre fil cette semaine",
        "corps": (
            "Bonjour,"
            "SEP Sur X (anciennement Twitter), votre compte @EntrepriseDemoFR a connu un pic d'activité : "
            "4 nouveaux abonnés, 23 likes sur votre thread sur la CNIL et l'IA, 1 mention par "
            "@RSSI_asso. Consultez les notifications : "
            '<a href="https://x.com/notifications">Mes notifications X</a>.'
            "Vous pouvez modifier vos préférences email à tout moment dans les paramètres du compte."
        ),
    },
    # ---------------- Facture RH / paie interne -------------
    {
        "expediteur": "paie@entreprise-demo.fr",
        "destinataire": "employe@entreprise-demo.fr",
        "sujet": "Votre bulletin de paie Septembre 2026 est disponible sur l'intranet",
        "corps": (
            "Bonjour Hugo,"
            "SEP Votre bulletin de paie du mois de septembre 2026 est maintenant disponible dans "
            'votre espace sécurisé : <a href="https://intranet.entreprise-demo.fr/espace-salarie/paie">Espace Salarié Intranet</a>.'
            "Vous y trouverez également vos attestations fiscales, votre solde de congés payés "
            "(22 jours restants), et le récapitulatif des tickets restaurant. "
            "Virement du salaire net (2 845,12 €) interviendra le 30 septembre au matin sur votre compte bancaire habituel."
        ),
    },
    # ---------------- Services internes IT légitimes -------------
    {
        "expediteur": "informatique@entreprise-demo.fr",
        "destinataire": "nouveau.salarie@entreprise-demo.fr",
        "sujet": "Bienvenue — Identifiants & procédure pour changer votre mot de passe initial",
        "corps": (
            "Bonjour et bienvenue dans l'équipe !"
            "SEP Voici vos identifiants d'accès au domaine Entreprise Démo : "
            "login : nouveau.salarie. Pour définir votre mot de passe initial, merci de vous rendre "
            'exclusivement sur notre portail interne : <a href="https://intranet.entreprise-demo.fr/password">Intranet Entreprise-demo / Mot de passe</a>.'
            "Un conseiller du support se tient à votre disposition au poste 987 durant la semaine. "
            "Rappel : aucun email interne ne vous demandera votre mot de passe en réponse directe."
        ),
    },
    {
        "expediteur": "formation@entreprise-demo.fr",
        "destinataire": "employe@entreprise-demo.fr",
        "sujet": "Inscription confirmée — Formation RGPD & CNIL 2026 (obligatoire tous les 2 ans)",
        "corps": (
            "Bonjour,"
            "SEP Votre inscription à la formation interne « RGPD & CNIL, actualités 2026 » est confirmée. "
            "La formation se tiendra en distanciel via Teams le 10 octobre de 9h à 12h30, animée par "
            "Me DUBOIS, avocat spécialisé en protection des données. "
            "Recevez le lien de connexion 1h avant le début sur votre adresse mail habituelle. "
            "Merci de vous munir de votre carte multiservice et du document de pré-lecture disponible sur l'intranet."
        ),
    },
]


def generer_un_sain(modele: dict, id_: int) -> dict:
    sujet = modele["sujet"]
    corps = modele["corps"]
    # Texte : sujet SEP corps (convention du simulateur historique)
    texte = f"{sujet} SEP {corps.replace('SEP ', ' ')}"
    return {
        "id": id_,
        "expediteur": modele["expediteur"],
        "destinataire": modele["destinataire"],
        "sujet": sujet,
        "corps": corps,
        "texte": texte,
        "label_phishing": 0,
    }


def main():
    # Vérifier existant
    with open(CHEMIN, "r", encoding="utf-8", newline="") as f:
        lignes = list(csv.reader(f))
    entete = lignes[0]
    dernier_id = max(int(li[0]) for li in lignes[1:])
    taille_avant = len(lignes) - 1
    print(f"Corpus existant : {taille_avant} lignes, dernier id = {dernier_id}")

    # Générer doublons contrôlés (chaque modèle présenté 3x avec variations
    # légères pour donner du poids statistique)
    lignes_nouvelles = []
    id_courant = dernier_id + 1
    for modele in MODELES:
        # 3 variantes pour casser la mémorisation parfaite :
        #  1) modèle tel quel
        #  2) modèle avec expéditeur sous format "Service X <email>"
        #  3) modèle légèrement reformulé (corps)
        for variante in range(3):
            m = dict(modele)
            if variante == 1:
                nom = m["expediteur"].split("@")[0].replace(".", " ").title()
                m = dict(m)
                m["expediteur"] = f"Service {nom} <{modele['expediteur']}>"
            elif variante == 2:
                # Reformulation : permutation phrases d'intro et de fin
                intro_autres = [
                    "Cher membre de l'équipe, ",
                    "Bonjour à vous, ",
                    "Chers abonnés, ",
                    "Bonjour et merci pour votre fidélité, ",
                ]
                fin_autres = [
                    " À très bientôt.",
                    " Cordialement, l'équipe éditoriale.",
                    " N'hésitez pas à nous contacter pour tout complément d'information.",
                    " Bien à vous.",
                ]
                m = dict(m)
                m["corps"] = (
                    random.choice(intro_autres).replace("SEP", "")
                    + "SEP "
                    + m["corps"].replace("SEP ", "", 1).rsplit(".", 1)[0]
                    + random.choice(fin_autres)
                )
            if id_courant > dernier_id + 80:
                break
            lignes_nouvelles.append(generer_un_sain(m, id_courant))
            id_courant += 1
        if id_courant > dernier_id + 80:
            break

    # Ajouter au CSV
    with open(CHEMIN, "a", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=entete)
        for ligne in lignes_nouvelles:
            writer.writerow(ligne)
    print(f"Ajoutés : {len(lignes_nouvelles)} courriels SAINS (newsletters, SaaS, légitimes).")
    print(f"NOUVEAU corpus : {taille_avant + len(lignes_nouvelles)} courriels.")

    # Validation rapide
    import pandas as pd
    df = pd.read_csv(CHEMIN, encoding="utf-8")
    print(f"Distribution finale : {int((df.label_phishing == 0).sum())} SAINS · "
          f"{int((df.label_phishing == 1).sum())} PHISH · "
          f"ratio = {df.label_phishing.mean():.2%}")


if __name__ == "__main__":
    main()
