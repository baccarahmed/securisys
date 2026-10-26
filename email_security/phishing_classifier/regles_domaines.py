#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
regles_domaines.py — Signal « domaine » du filtre anti-phishing
================================================================
Plateforme de sécurisation d'entreprise — Prototype
Piste d'évolution 5 (enrichissement, première brique).

Signal À LA HAUSSE (historique) :
  · la rareté d'un TLD fantaisiste (.top, .xyz, .buzz…)
  · l'IMITATION (typosquat léger) : libellé singeant un service
    (argent, identifiants, livraison, administration)

Signal À LA BAISSE (NOUVEAU 2026-09, symétrique) :
  · WHITELIST domaines de confiance (interne, admin, SaaS, livraison)
  · vérification SPF/DKIM/DMARC depuis headers Gmail API
  · requalification HAMEÇONNAGE → SUSPECT → SAIN (principe de précaution
    symétrique, jamais de la hausse via ce canal)
"""

from __future__ import annotations

import re

# ---------------------------------------------------------------------
# Expressions rationnelles — URL extraction depuis texte
# ---------------------------------------------------------------------
_URL_RE = re.compile(r"https?://[^\s<>\"'()\[\],;]+", re.IGNORECASE)

_EXPEDITEUR_RE = re.compile(r"<([^<>]+)>|([^\s<][^<]*@[^\s>]+)")

# ---------------------------------------------------------------------
# Dictionnaires de règles
# ---------------------------------------------------------------------

TLD_SUSPECTS = {
    ".top", ".xyz", ".buzz", ".ws", ".online", ".info", ".download",
    ".click", ".link", ".stream", ".icu", ".site", ".quest", ".rest",
    ".gq", ".tk", ".ml", ".cf", ".ga",
}

MOTIFS_IMITATION = (
    "login", "secure", "securit", "securis", "verif", "admin", "compte",
    "carte", "solde", "facture", "colis", "abonn", "motdepasse",
    "password", "mutuelle", "virement", "douane", "badge",
    "recouvrement", "rembours", "paiement", "retrait", "confirmation",
)

# Domaines whitelistés — émetteurs d'emails légitimes
DOMAINES_DE_CONFIANCE: set[str] = {
    # Interne démo
    "entreprise-demo.fr",
    # Administrations françaises
    "impots.gouv.fr", "douane.gouv.fr", "service-public.fr",
    "ameli.fr", "urssaf.fr", "pole-emploi.fr",
    # Banques & finance
    "banque-france.fr", "credit-agricole.fr", "societegenerale.com",
    "bnpparibas.fr", "lcl.fr", "caissedesdepots.fr",
    # Transport & livraison
    "laposte.fr", "chronopost.fr", "colissimo.fr", "ups.com",
    "dhl.com", "fedex.com",
    # SaaS & cloud bureautique
    "google.com", "gmail.com", "outlook.com", "microsoft.com",
    "office365.com", "linkedin.com", "slack.com", "notion.so",
    "github.com", "gitlab.com", "atlassian.net", "trello.com",
    "dropbox.com", "zoom.us", "teams.microsoft.com", "apple.com",
    "icloud.com",
    # E-commerce officiel
    "amazon.fr", "amazon.com", "cdiscount.com", "fnac.com",
    "leclerc", "intermarche.com", "carrefour.fr",
    # Médias & institutionnels
    "lemonde.fr", "figaro.fr", "mediapart.fr", "radiofrance.fr",
    # Réseaux sociaux
    "facebook.com", "instagram.com", "twitter.com", "x.com",
    "youtube.com", "tiktok.com",
    # Recrutement
    "indeed.com", "glassdoor.com", "welcometothejungle.com", "jobteaser.com",
}


# ---------------------------------------------------------------------
# Helpers : domaines, URLs, expéditeurs
# ---------------------------------------------------------------------


def extraire_urls(texte: str) -> list[str]:
    return [u.lower() for u in _URL_RE.findall(texte or "")]


def extraire_domaine(url: str) -> str:
    hote = re.sub(r"^[a-z]+://", "", url or "")
    hote = hote.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
    if "@" in hote:
        hote = hote.rsplit("@", 1)[1]
    hote = re.sub(r":\d+$", "", hote)
    return hote.lstrip("www.").strip(".").lower()


def extraire_tld(domaine: str) -> str:
    if "." not in domaine:
        return ""
    return "." + domaine.rsplit(".", 1)[1]


def _racine_domaine_complet(domaine: str) -> str:
    d = (domaine or "").lower().strip(".")
    if not d or d.count(".") == 0:
        return d
    parties = d.split(".")
    if len(parties) >= 3:
        fin = ".".join(parties[-2:])
        if fin in {"gouv.fr", "asso.fr", "com.fr", "org.fr",
                   "co.uk", "co.jp", "com.br", "ac.uk",
                   "co.nz", "com.au"}:
            return ".".join(parties[-3:])
    return ".".join(parties[-2:])


def extraire_email_expediteur(expediteur_brut: str) -> str:
    if not expediteur_brut:
        return ""
    m = _EXPEDITEUR_RE.search(expediteur_brut.strip())
    if not m:
        return ""
    return (m.group(1) or m.group(2) or "").strip().lower()


def expediteur_de_confiance(expediteur_brut: str) -> tuple[bool, str]:
    email = extraire_email_expediteur(expediteur_brut)
    if not email or "@" not in email:
        return False, ""
    domaine = email.split("@", 1)[1].lower().strip().strip(".")
    if domaine in DOMAINES_DE_CONFIANCE:
        return True, domaine
    racine = _racine_domaine_complet(domaine)
    if racine in DOMAINES_DE_CONFIANCE:
        return True, racine
    for d in DOMAINES_DE_CONFIANCE:
        if domaine.endswith("." + d):
            return True, d
    return False, racine


def spf_dkim_dmarc_valides(headers_auth: dict | None) -> bool:
    if not headers_auth:
        return False
    spf = str(headers_auth.get("spf", "none")).lower()
    dkim = str(headers_auth.get("dkim", "none")).lower()
    dmarc = str(headers_auth.get("dmarc", "none")).lower()
    auth_ok = (spf == "pass") or (dkim == "pass")
    dmarc_ok = dmarc in {"pass", "quarantine", "none", "p=none"}
    return auth_ok and dmarc_ok


# ---------------------------------------------------------------------
# Signal à la HAUSSE : domaines suspects
# ---------------------------------------------------------------------


def domaine_suspect(domaine: str) -> tuple[bool, list[str]]:
    dome = extraire_domaine(domaine)
    if not dome:
        return False, []
    raisons: list[str] = []

    # Court-circuit : domaine whitelisté NE PEUT PAS être suspect
    est_conf, _ = expediteur_de_confiance(f"noreply@{dome}")
    if est_conf:
        return False, []

    tld = extraire_tld(dome)
    if tld in TLD_SUSPECTS:
        raisons.append(
            f"TLD {tld} rare ou fantaisiste (.top/.xyz…) sur « {dome} »"
        )
    libelle = dome.split(".")[0]
    imitation = next((m for m in MOTIFS_IMITATION if m in libelle), None)
    if imitation:
        raisons.append(
            f"libellé tiers « {libelle} » lié à un service "
            f"délégué/financier (motif : {imitation})"
        )
    return bool(raisons), raisons


def analyser(texte: str) -> dict:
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


# ---------------------------------------------------------------------
# Requalifications unidirectionnelles
# ---------------------------------------------------------------------


def requalifier(verdict_actuel: str, marque: bool) -> str:
    """
    (Pure) Monotone CROISSANTE. Seule la hausse est autorisée :
    SAIN + marque → SUSPECT ; jamais de HAMEÇONNAGE direct (réservé au
    classifieur ML).
    """
    if marque and verdict_actuel == "SAIN":
        return "SUSPECT"
    return verdict_actuel


def requalifier_vers_le_bas(
    verdict_actuel: str,
    expediteur_brut: str = "",
    auth_headers: dict | None = None,
    probabilite_phish: float | None = None,
) -> tuple[str, list[str]]:
    """
    (Pure) Monotone DÉCROISSANTE. Symétrique de requalifier().
    Conditions : domaine whitelisté ET (SPF=pass OU DKIM=pass) ET
    probabilité pas trop élevée :
      · HAMEÇONNAGE → SUSPECT si p < 0.90
      · SUSPECT     → SAIN    si p < 0.60
    """
    raisons: list[str] = []
    if verdict_actuel not in {"HAMEÇONNAGE", "SUSPECT"}:
        return verdict_actuel, raisons
    domaine_ok, domaine_trouve = expediteur_de_confiance(expediteur_brut)
    if not domaine_ok:
        return verdict_actuel, raisons
    auth_ok = spf_dkim_dmarc_valides(auth_headers)
    if not auth_ok:
        raisons.append(
            f"Domaine {domaine_trouve} whitelisté mais "
            f"authentification insuffisante — pas de requalification"
        )
        return verdict_actuel, raisons
    p = float(probabilite_phish) if probabilite_phish is not None else 0.5
    if verdict_actuel == "HAMEÇONNAGE" and p < 0.90:
        raisons.append(
            f"Expéditeur certifié {domaine_trouve} + auth valide — "
            f"HAMEÇONNAGE → SUSPECT (p={p:.0%} < 90%)"
        )
        return "SUSPECT", raisons
    if verdict_actuel == "SUSPECT" and p < 0.60:
        raisons.append(
            f"Expéditeur certifié {domaine_trouve} + auth valide — "
            f"SUSPECT → SAIN (p={p:.0%} < 60%)"
        )
        return "SAIN", raisons
    raisons.append(
        f"Expéditeur {domaine_trouve} confiance mais p={p:.0%} trop élevé ; "
        f"{verdict_actuel} préservé"
    )
    return verdict_actuel, raisons


def signal_confiance(expediteur_brut: str, auth_headers: dict | None = None) -> dict:
    domaine_ok, domaine = expediteur_de_confiance(expediteur_brut)
    auth_ok = spf_dkim_dmarc_valides(auth_headers)
    return {
        "domaine_whiteliste": domaine_ok,
        "domaine": domaine,
        "spf_dkim_dmarc_ok": auth_ok,
        "niveau_confiance": (
            "HAUT" if domaine_ok and auth_ok else
            "MOYEN" if domaine_ok and not auth_ok else
            "FAIBLE" if not domaine_ok and auth_ok else
            "NUL"
        ),
    }
