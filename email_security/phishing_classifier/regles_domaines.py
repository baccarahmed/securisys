#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
regles_domaines.py — Signal « domaine » du filtre anti-phishing
================================================================
Plateforme de sécurisation d'entreprise — Prototype
Piste d'évolution 5 (enrichissement, première brique).

Le bag-of-words (TF-IDF + logit) classe un courriel sur SES MOTS ; il
ignore la matière des LIENS qu'il contient. Ce module ajoute, côté RÈGLES
(déterministes, lisibles — mêmes vertus que le playbook SIEM), un second
regard sur les URL et leurs domaines :

  · la rareté d'un domaine de premier niveau (TLD) fantaisiste, très
    fréquente chez les menaces (.top, .xyz, .buzz…) ;
  · l'IMITATION (typosquat léger) : un domaine TIERS dont le libellé
    singe un service lié à l'argent ou à l'administration, au sens large
    (« login », « compte », « facture », « colis », « rembours »…).

Règles volontairement conservatrices : aucun domaine du référentiel
interne (entreprise-demo.fr) ou neutre (exemple.com) n'est déclenché —
c'est le contrât « pas de faux positif » vérifié par les tests.

Le VERDICT final reste porté par predict.py : ce module ne fournit qu'un
SIGNAL binaire + ses raisons (principe SOC : le joueur est
l'analyste, pas la boîte noire).
"""

from __future__ import annotations

import re

# TLD rares/fantaisistes — sur-représentés dans le phishing 2020+.
TLD_SUSPECTS = {
    ".top", ".xyz", ".buzz", ".ws", ".online", ".info", ".download",
    ".click", ".link", ".stream", ".icu", ".site", ".quest", ".rest",
    ".gq", ".tk", ".ml", ".cf", ".ga",
}

# Libellés dont la présence dans un domaine TIERS évoque l'imitation
# d'un service (argent, identifiants, livraison, administration).
MOTIFS_IMITATION = (
    "login", "secure", "securit", "securis", "verif", "admin", "compte",
    "carte", "solde", "facture", "colis", "abonn", "motdepasse",
    "password", "mutuelle", "virement", "douane", "badge",
    "recouvrement", "rembours", "paiement", "retrait", "confirmation",
)

_URL_RE = re.compile(r"https?://[^\s<>\"'()\[\],;]+", re.IGNORECASE)


def extraire_urls(texte: str) -> list[str]:
    """(Pure) Toutes les URLs http(s) du texte, nettoyées (minuscules)."""
    return [u.lower() for u in _URL_RE.findall(texte or "")]


def extraire_domaine(url: str) -> str:
    """(Pure) Hôte d'une URL, sans schéma, userinfo, port ni chemin."""
    hote = re.sub(r"^[a-z]+://", "", url or "")
    hote = hote.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
    if "@" in hote:                      # userinfo éventuel
        hote = hote.rsplit("@", 1)[1]
    hote = re.sub(r":\d+$", "", hote)
    return hote.lstrip("www.").strip(".").lower()


def extraire_tld(domaine: str) -> str:
    """(Pure) Dernier niveau du domaine, préfixé d'un point ('.fr', '.top')."""
    if "." not in domaine:
        return ""
    return "." + domaine.rsplit(".", 1)[1]


def domaine_suspect(domaine: str) -> tuple[bool, list[str]]:
    """
    (Pure) Juge un domaine : (signal, raisons lisibles).
    La réussite TLD OU l'imitation suffit à lever le signal ; les raisons
    alimentent le verdict explicable.
    """
    dome = extraire_domaine(domaine)
    if not dome:
        return False, []
    raisons: list[str] = []

    tld = extraire_tld(dome)
    if tld in TLD_SUSPECTS:
        raisons.append(f"TLD {tld} rare ou fantaisiste (.top/.xyz…) "
                       f"sur « {dome} »")

    libelle = dome.split(".")[0]         # partie « dite » du domaine tiers
    imitation = next((m for m in MOTIFS_IMITATION if m in libelle), None)
    if imitation:
        raisons.append(f"libellé tiers « {libelle} » lié à un service "
                       f"délégué/financier (motif : {imitation})")

    return bool(raisons), raisons


def analyser(texte: str) -> dict:
    """
    (Pure) Signal agrégé pour un message : nombre d'URL, domaines
    suspects, raisons, et le drapeau binaire « marque ».
    """
    urls = extraire_urls(texte)
    domaines = {extraire_domaine(u) for u in urls if extraire_domaine(u)}
    raisons: list[str] = []
    suspects = set()
    for domaine in sorted(domaines):
        flag, motifs = domaine_suspect(domaine)
        if flag:
            suspects.add(domaine)
            raisons.extend(motifs)
    return {
        "nb_urls": len(urls),
        "domaines": domaines,
        "domaines_suspects": suspects,
        "raisons": raisons,
        "marque": bool(suspects),
    }


def requalifier(verdict_actuel: str, marque: bool) -> str:
    """
    (Pure) Le signal domaine ne fait JAMAIS baisser un verdict : un
    « SAIN » porteur d'un lien suspect remonte en « SUSPECT » (jamais en
    « HAMEÇONNAGE », qui reste la chasse gardée de la probabilité modèle).
    """
    if marque and verdict_actuel == "SAIN":
        return "SUSPECT"
    return verdict_actuel