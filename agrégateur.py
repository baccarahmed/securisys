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
    gsb_menace: bool | None = None,
    vt_malveillant: bool | None = None,
) -> dict[str, str]:
    """
    Détermine le verdict final à partir de cinq signaux indépendants.

    Cascade de décision (ordre de priorité DÉCROISSANT, jamais de baisse) :
      1. Modèle probabiliste ML            → verdict initial (SAIN/SUSPECT/HAMEÇONNAGE)
      2. Règles de domaine (marque)        → ESCALADE SAIN → SUSPECT seulement
      3. Complément SIEM (forest/playbook) → renforcement via commentaire
      4. Google Safe Browsing v5           → ESCALADE : SAIN→SUSPECT, SUSPECT→HAMEÇONNAGE
      5. VirusTotal (URL/file/IP scan)    → ESCALADE : SAIN→SUSPECT, SUSPECT→HAMEÇONNAGE

    Les nouveaux signaux (GSB / VT) ne peuvent que FAIRE MONTER un verdict.
    Ils n'en font JAMAIS descendre (HAMEÇONNAGE → SUSPECT → SAIN interdit).
    Si `None` ou `False`, le signal est considéré "non déterminant" et le
    verdict en cours est conservé tel quel.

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
    gsb_menace : bool | None, optionnel
        True si Google Safe Browsing a listé AU MOINS une URL du message.
        None = non vérifié (équivaut à "pas de signal" → pas d'escalade).
    vt_malveillant : bool | None, optionnel
        True si VirusTotal classe AU MOINS une URL / IP du message comme
        malveillante (selon seuil VT). None = non vérifié.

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

    # =====================================================================
    # [NEW 2026-09] Cascade VÉRIFICATIONS EXTERNES — ESCALADE UNIQUEMENT
    # Règle d'or : on ne fait MONTER que les verdicts, on ne BAISSE JAMAIS.
    # Ordre : Google Safe Browsing d'abord, puis VirusTotal pour renforcer.
    # =====================================================================
    signaux_externes: list[str] = []
    if gsb_menace is True:
        signaux_externes.append("Google Safe Browsing = MENACE")
        if verdict == "SAIN":
            verdict = "SUSPECT"
        elif verdict == "SUSPECT":
            verdict = "HAMEÇONNAGE"
        # si HAMEÇONNAGE → pas de changement (juste renforcement commentaire)

    if vt_malveillant is True:
        signaux_externes.append("VirusTotal = MALVEILLANT")
        if verdict == "SAIN":
            verdict = "SUSPECT"
        elif verdict == "SUSPECT":
            verdict = "HAMEÇONNAGE"
        # si HAMEÇONNAGE → inchangé

    if signaux_externes:
        if commentaire and commentaire != "aucun signal secondaire":
            commentaire = commentaire + " | " + " + ".join(signaux_externes)
        else:
            commentaire = " + ".join(signaux_externes)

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