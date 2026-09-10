#!/usr/bin/env python3
# -*- coding: utf-8
"""
agrégateur.py — Regroupement des signaux phishing / domaine
================================================================
Fournit la fonction _agreger_verdicts utilisée par pipeline.py pour
fonder le verdict final à partir de trois sources :
  1. Modèle TF-IDF + régression logistique (probabilité).
  2. Règles de domaine (signal ``marque`` issu de ``regles_domaines``).
  3. Règles SIEM internes (playbook, isolation forest).

Séparation calcul / effet de bord : toutes les fonctions sont pures ;
l'appelant décide quoi en faire de côté écriture DB / journal.
"""

from __future__ import annotations

from typing import Any, Dict, List, Tuple

# ---------------------------------------------------------
# Seuils décisionnels (identiques à ceux de predict.py)
# ---------------------------------------------------------

SEUIL_SUR = 0.70     # >= 0.70 -> HAMEÇONNAGE
SEUIL_DOUBLE = 0.35  # <= 0.35 -> SAIN ; sinon -> SUSPECT


# ---------------------------------------------------------
# Fonction principale d'agrégation
# ---------------------------------------------------------

def _agreger_verdicts(
    probabilite: float,
    signal_domaine_marque: bool,
    alerte_forest: bool = False,
    alerte_playbook: bool = False,
) -> dict[str, str]:
    """
    Détermine le verdict final à partir de trois signaux indépendants.

    Règles de priorité (ordre décroissant) :

    1. Modèle probabiliste (TF-IDF + logit) :
       - prob >= 0.70 -> HAMEÇONNAGE
       - prob <= 0.35 -> SAIN
       - sinon -> SUSPECT (zone grise).

    2. Signal domaine (regles_domaines.analyse) :
       - Si verdict actuel = SAIN et signal domaine = True -> SUSPECT
         (jamais dégradation vers HAMEÇONNAGE).
       - Si verdict actuel = HAMEÇONNAGE et signal domaine = True -> reste HAMEÇONNAGE
         (le signal domaine ne fait que renforcer).

    3. Complément SIEM (Isolation Forest + playbook) :
       - Si forêt signalée + playbook signalé -> renforcement du verdict existant.
       - Si seulement un des deux -> mentionné dans le commentaire, verdict
         inchangé.

    Parameters
    ----------
    probabilite : float
        Probabilité brute du modèle (0..1), issue de predict.classe().
    signal_domaine_marque : bool
        Issue de regles_domaines.analyse(texte)["marque"].
    alerte_forest : bool, optionnel
        True si Isolation Forest a déclenché (défaut False).
    alerte_playbook : bool, optionnel
        True si playbook SIEM a déclenché (défaut False).

    Returns
    -------
    dict[str, str]
        Clé ``"verdict"`` : l'un des trois constants HAMEÇONNAGE / SUSPECT / SAIN.
        Clé ``"commentaire"`` : chaîne lisible expliquant le raisonnement.
    """
    # Début : décision modèle
    if probabilite >= SEUIL_SUR:
        verdict = "HAMEÇONNAGE"
    elif probabilite <= SEUIL_DOUBLE:
        verdict = "SAIN"
    else:
        verdict = "SUSPECT"
    # Fin décision modèle

    # Début : qualification domaine
    if signal_domaine_marque:
        # Le signal domaine ne baisse jamais un verdict déjà HAMEÇONNAGE
        if verdict == "SAIN":
            verdict = "SUSPECT"
        # Si déjà HAMEÇONNAGE -> reste HAMEÇONNAGE (renforcement)
    # Fin qualification domaine

    # Début : complément SIEM
    commentaire_parts: list[str] = []
    siem_renforce = False
    if alerte_forest and alerte_playbook:
        siem_renforce = True
        commentaire_parts.append("déclenchement Isolation Forest + playbook SIEM")
    elif alerte_forest:
        commentaire_parts.append("déclenchement Isolation Forest")
    elif alerte_playbook:
        siem_renforce = True
        commentaire_parts.append("déclenchement playbook SIEM")

    # Construction du commentaire selon le verdict de base
    if verdict == "HAMEÇONNAGE" and siem_renforce:
        commentaire = "renforcement via {}".format(", ".join(commentaire_parts))
    elif verdict == "SUSPECT" and signal_domaine_marque:
        commentaire = "signal domaine {}".format(", ".join(commentaire_parts)) if commentaire_parts else "signal domaine détecté"
    elif verdict == "SUSPECT" and siem_renforce:
        commentaire = "renforcement SIEM {}".format(", ".join(commentaire_parts))
    else:
        commentaire = " ; ".join(commentaire_parts) if commentaire_parts else "aucun signal secondaire"

    return {"verdict": verdict, "commentaire": commentaire}


# ---------------------------------------------------------
# Fonction utilitaire de diagnostic (optionnelle)
# ---------------------------------------------------------

def commentaire_explicatif(m: dict[str, str]) -> str:
    """Retourne une chaîne lecture pour le développeur / auditeur."""
    return "verdict={} | {}".format(m["verdict"], m["commentaire"])


# ---------------------------------------------------------
# Point d'entrée de test (optionnel)
# ---------------------------------------------------------

if __name__ == "__main__":  # pragma: no cover
    scénarios = [
        (0.80, False, False, False),
        (0.20, False, False, False),
        (0.50, False, False, False),
        (0.50, True, False, False),
        (0.50, True, True, False),
        (0.50, False, True, True),
    ]
    for prob, domaine, forest, playbook in scénarios:
        resultat = _agreger_verdicts(prob, domaine, forest, playbook)
        print("prob={} domaine={} forest={} playbook={} → {} | {}".format(
            prob, domaine, forest, playbook, resultat["verdict"], resultat["commentaire"]))