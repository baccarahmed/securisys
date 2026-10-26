#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
extractors.py — Extracteurs de liens et de métadonnées depuis corps d'email
=========================================================================
Extraiturs pures (pas de I/O, pas de dépendance Streamlit), réutilisables
par pipeline.py ou tout autre module d'ingestion.

Séparation stricte : calcul pur ↔ effets de bord (journal, DB, API).

Extraction HTML : utilise BeautifulSoup (parseur HTML réel) avec fallback
sur regex si la dépendance est absente ou si le HTML est mal formé.
"""

from __future__ import annotations

import re
from urllib.parse import urlparse, unquote

# ---------------------------------------------------------------------
# Détection BeautifulSoup (parseur HTML officiel) avec fallback regex
# ---------------------------------------------------------------------
try:
    from bs4 import BeautifulSoup
    _BS4_DISPO = True
except ImportError:  # pragma: no cover - ne doit jamais arriver en prod
    BeautifulSoup = None
    _BS4_DISPO = False

# ---------------------------------------------------------------------
# Expressions rationnelles de fallback (jamais le chemin préféré)
# ---------------------------------------------------------------------

# URLs en texte brut (commencent par http:// ou https://)
_URL_TEXT_RE = re.compile(r'(?:https?://)[^\s>"\']+')

# Fallback regex pour href — utilisé SEULEMENT si BS4 indisponible
_URL_HTML_FALLBACK_RE = re.compile(r'''(?i)href\s*=\s*["']([^"']+)["']''')

# Liens relatifs (chemins /, ./, ../) — complète BS4 pour les fragments hors <a>
_RELATIVE_LINK_RE = re.compile(r'["\']((?:/|\.\/|\.\.\/)[^"\'\s>]+)["\']')

# ---------------------------------------------------------------------
# Extracteur : texte visible (hors balises HTML / CSS / JS)
# ---------------------------------------------------------------------


def extraire_texte_visible(html_ou_texte: str) -> str:
    """
    (Pure) Extrait le TEXTE VISIBLE d'un contenu HTML :
      - supprime <script>, <style>, <!-- commentaires -->
      - supprime toutes les balises HTML
      - normalise les espaces multiples / retours à la ligne

    Si le contenu n'est PAS du HTML (texte brut avec SEP), retourne tel quel.

    C'est la brique de base pour séparer « features structure HTML » des
    « features contenu sémantique ».
    """
    if not html_ou_texte:
        return ""
    # Heuristique : si ça contient <a href= ou <p> ou <div> → HTML probable
    contient_html = (
        "<a " in html_ou_texte.lower()
        or "<p>" in html_ou_texte.lower()
        or "<div" in html_ou_texte.lower()
        or "<html" in html_ou_texte.lower()
        or "<body" in html_ou_texte.lower()
        or "<br" in html_ou_texte.lower()
    )
    if not contient_html:
        # Texte brut : juste normaliser les espaces
        return re.sub(r"\s+", " ", html_ou_texte).strip()
    if _BS4_DISPO:
        try:
            soup = BeautifulSoup(html_ou_texte, "lxml")
            for tag in soup(["script", "style", "noscript", "meta", "link"]):
                tag.decompose()
            texte = soup.get_text(separator=" ", strip=True)
            return re.sub(r"\s+", " ", texte).strip()
        except Exception:
            pass
    # Fallback regex : retirer les balises
    sans_com = re.sub(r"<!--.*?-->", " ", html_ou_texte, flags=re.S)
    sans_script = re.sub(r"<script\b.*?</script>", " ", sans_com, flags=re.S | re.I)
    sans_style = re.sub(r"<style\b.*?</style>", " ", sans_script, flags=re.S | re.I)
    sans_tags = re.sub(r"<[^>]+>", " ", sans_style)
    return re.sub(r"\s+", " ", sans_tags).strip()


# ---------------------------------------------------------------------
# Extracteur : liens depuis balisage HTML (balise <a href>)
# ---------------------------------------------------------------------


def liens_depuis_html(texte: str) -> list[str]:
    """
    (Pure) Extrait toutes les valeurs d'attribut href des balises <a>
    depuis un corps HTML, au moyen d'un VRAI parseur HTML (BeautifulSoup).

    Aucun fragment CSS/HTML n'est récupéré (ex: « color:#06c; » dans un
    attribut style, texte de commentaire conditionnel).

    Si BeautifulSoup est indisponible (jamais en environnement normal),
    fallback sur une regex ciblée pour assurer une dégradation gracieuse.
    """
    if not texte:
        return []
    resultats: list[str] = []
    if _BS4_DISPO:
        try:
            soup = BeautifulSoup(texte, "lxml")
            for a in soup.find_all("a", href=True):
                href = a.get("href")
                if href:
                    net = str(href).strip().strip('"\'')
                    if net and net not in resultats:
                        resultats.append(net)
            return resultats
        except Exception:
            pass
    # Fallback regex (jamais prioritaire)
    raw = _URL_HTML_FALLBACK_RE.findall(texte or "")
    for u in raw:
        u = u.strip().strip('>\'" ')
        if u and u not in resultats:
            resultats.append(u)
    return resultats


# ---------------------------------------------------------------------
# Extracteur : URLs en texte brut
# ---------------------------------------------------------------------


def urls_texte_brut(texte: str) -> list[str]:
    """
    (Pure) Trouve les URLs http/https qui apparaissent dans le TEXTE LIBRE
    (c.-à-d. hors balises HTML). Si BeautifulSoup est disponible, on
    extrait d'abord le texte visible depuis le HTML afin d'éviter que
    des fragments CSS/JS ou des attributs href encodés polluent la
    détection.
    """
    if not texte:
        return []
    recherche_sur = extraire_texte_visible(texte)
    return [u.strip().rstrip(".,;:!)]}>\"") for u in _URL_TEXT_RE.findall(recherche_sur)]


# ---------------------------------------------------------------------
# Extracteur : métadonnées structure HTML (features séparées du TF-IDF)
# ---------------------------------------------------------------------


def metadonnees_structure_html(html_ou_texte: str) -> dict:
    """
    (Pure) Retourne un dict de FEATURES NUMÉRIQUES décrivant la STRUCTURE
    HTML d'un email. Ces features NE doivent PAS rentrer dans le TF-IDF
    (ce qui polluerait le vocabulaire). Elles sont destinées à être
    concaténées au vecteur TF-IDF ou utilisées par un classifieur séparé.

    Clefs renvoyées :
      - nb_liens_total       : nombre total de liens <a href>
      - nb_liens_domaines_diff : nombre de domaines distincts des liens
      - contient_html        : 1 si balises HTML détectées sinon 0
      - ratio_texte_vs_html  : len(texte_visible) / max(1, len(brut))
      - nb_images            : nombre de balises <img>
      - nb_balises_form      : présence de <form>, <input> (1/0)
      - urls_avec_ip         : 1 si une IPv4 est détectée dans une URL
    """
    brut = html_ou_texte or ""
    contient_html = int(
        bool(re.search(r"<\s*(a|p|div|br|html|body|table|img|form)\b", brut, re.I))
    )
    liens = liens_depuis_html(brut)
    domaines = set()
    for u in liens:
        try:
            h = urlparse(u).hostname or ""
            if h:
                domaines.add(h.lower().lstrip("www."))
        except Exception:
            pass
    texte_visible = extraire_texte_visible(brut)
    ratio = len(texte_visible) / max(1, len(brut))
    nb_img = 0
    if contient_html and _BS4_DISPO:
        try:
            soup = BeautifulSoup(brut, "lxml")
            nb_img = len(soup.find_all("img"))
            a_form = int(bool(soup.find_all(["form", "input"])))
        except Exception:
            a_form = int(bool(re.search(r"<\s*(form|input)\b", brut, re.I)))
    else:
        a_form = int(bool(re.search(r"<\s*(form|input)\b", brut, re.I)))
    # IPv4 détectée dans le texte
    urls_texte = urls_texte_brut(brut) + [l for l in liens if l.startswith("http")]
    re_ipv4 = re.compile(r"http[s]?://(?:\d{1,3}\.){3}\d{1,3}")
    urls_avec_ip = int(any(re_ipv4.search(u) for u in urls_texte))
    return {
        "nb_liens_total": len(liens),
        "nb_liens_domaines_diff": len(domaines),
        "contient_html": contient_html,
        "ratio_texte_vs_html": round(min(1.0, ratio), 3),
        "nb_images": nb_img,
        "presence_formulaire": a_form,
        "urls_avec_ip": urls_avec_ip,
    }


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
        normalisé = lien.strip().strip('"').strip("'").rstrip(".,;:!)]}>")
        if lien and normalisé not in seen:
            seen.add(normalisé)
            resultats.append(normalisé)

    for lien in urls_texte_brut(texte):
        normalisé = nettoyer_url(lien).strip('"').strip("'").rstrip(">")
        if normalisé and normalisé not in seen:
            seen.add(normalisé)
            resultats.append(normalisé)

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