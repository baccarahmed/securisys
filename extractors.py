#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
extractors.py — Extracteurs de liens et de métadonnées depuis corps d'email
=========================================================================
Extraiturs pures (pas de I/O, pas de dépendance Streamlit), réutilisables
par pipeline.py ou tout autre module d'ingestion.

Séparation stricte : calcul pur ↔ effets de bord (journal, DB, API).
"""

from __future__ import annotations

import re
from urllib.parse import urlparse, unquote

# ---------------------------------------------------------------------
# Expressions rationnelles de extraction
# ---------------------------------------------------------------------

# URL completes http/https (dans attributs href ou texte courant)
_URL_HTML_RE = re.compile(r'''(?i)href=["']?\s*["']?([^"'\s>]+)["']?\s*''')
# URLs en texte brut (commencent par http:// ou https://)
_URL_TEXT_RE = re.compile(r'(?:https?://)\S+')
# Liens relatifs commençant par / ou un nom de domaine partiel
_RELATIVE_LINK_RE = re.compile(r'(?i)["\']?\s*/[\w/\-.~%]+["\']?|["\']?\b(?:www\.)?[\w.\-]+\.[a-z]{2,}[\w/=\-\?%&~]*"?["\']?')

# ---------------------------------------------------------------------
# Extracteur : liens depuis balisage HTML (balise <a href>)
# ---------------------------------------------------------------------


def liens_depuis_html(texte: str) -> list[str]:
    """
    (Pure) Extrait toutes les valeurs d'attribut href d'une chaîne de
    caractères contenant du balisage HTML simple.

    Ne fait que chercher le pattern ``href="...`` ou ``href='...`` ; les
    URLs contenant des caractères spéciaux sont préservés tels quels.

    Renvoi une liste dépouillée des guillemets entourants.
    """
    raw = _URL_HTML_RE.findall(texte)
    nettoyé = []
    for u in raw:
        # Enlever d'éventuels paramètres de suivi déjà présents mais garder le reste
        u = u.strip('>\'" ')
        if u:
            nettoyé.append(u)
    return nettoyé


# ---------------------------------------------------------------------
# Extracteur : URLs en texte brut
# ---------------------------------------------------------------------


def urls_texte_brut(texte: str) -> list[str]:
    """
    (Pure) Trouve les URLs http/https qui apparaissent dans le texte libre
    (hors balisage HTML). Mode non-exclusif : une même URL trouvée via deux
    méthodes ne sera doublonnée que par le caller.
    """
    return [u.strip().rstrip(".,;:!)]}>") for u in _URL_TEXT_RE.findall(texte)]


# ---------------------------------------------------------------------
# Extracteur : combinaison triée et dédupliquée
# ---------------------------------------------------------------------


def tous_les_liens(texte: str) -> list[str]:
    """
    (Pure) Retourne l'union ordonnée (par ordre d'apparition) de tous les
    liens détectés dans *texte*, sans doublon.

    Ordre de préférence : 1) href HTML, 2) texte brut, 3) relatif.
    """
    seen: set[str] = set()
    resultats: list[str] = []

    for lien in liens_depuis_html(texte):
        normalisé = lien.strip().rstrip(".,;:!)]}>")
        if lien and normalisé not in seen:
            seen.add(normalisé)
            resultats.append(normalisé)

    for lien in urls_texte_brut(texte):
        if lien and lien not in seen:
            seen.add(lien)
            resultats.append(lien)

    # Ajout final des liens relatifs repérés via l'expression générale
    for lien in _RELATIVE_LINK_RE.findall(texte):
        normalisé = lien.strip().strip('"').strip("'").rstrip(".,;:!)]}>")
        if lien and normalisé not in seen:
            seen.add(normalisé)
            resultats.append(normalisé)

    return resultats


# ---------------------------------------------------------------------
# Fonction utilitaire : nettoyage simple d'une URL
# ---------------------------------------------------------------------


def nettoyer_url(url: str) -> str:
    """
    (Pure) Enlève les caractères parasites en fin de URL (ponctuation, )
    guillemets) et retourne le noyau URL.
    """
    return url.strip('"').strip("'").rstrip(".,;:!)]}>?")


# ---------------------------------------------------------------------
# Exemple d'usage (non inclus dans la bibliothèque, pour le développeur)
# ---------------------------------------------------------------------

if __name__ == "__main__":  # pragma: no cover
    échantillon = """
    <a href="https://example.com/chemin?cle=valeur">lien dans un <a>
    texte <a href='http://autre.com/page'>lien en simple</a>
    texte brut https://trois.com/ressource&param=valeur.
    """
    print("HTML :", liens_depuis_html(échantillon))
    print("Texte:", urls_texte_brut(échantillon))
    print("Tous :", tous_les_liens(échantillon))