#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
moteur_llm.py — Résumés par LLM LOCAL (Ollama), en option
==========================================================
Plateforme de sécurisation d'entreprise — Prototype
Phase 3, étape « rapport d'audit » (extension LLM).

Le rapport d'audit est produit par défaut en NLG (règles) : c'est le
choix de sobriété open-source, zéro réseau, zéro clé API. Ce module est
la PORTE D'INJECTION documentée pour un second moteur : un grand modèle
de langue exécuté LOCALEMENT via Ollama (libre, pas de donnée qui quitte
le poste).

Règle de sécurité : la sortie LLM est UNIQUEMENT du texte français rédigé
à partir d'un JSON de métriques déjà CALCULÉES. Le modèle ne voit jamais
de donnée brute (logs, courriels) : c'est la même discipline qu'une
synthèse de SIEM (on ne donne au générateur que des agrégats).

Modes (« moteur ») :
  - regles : NLG déterministe (défaut) ;
  - llm    : exige Ollama (http://localhost:11434) sinon échec clair ;
  - auto   : essaie Ollama, retombe proprement sur le NLG sinon.

USAGE (autotest) :
  python rapport_ia/moteur_llm.py --auto
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time

MODELE_DEFAUT = "llama3.2"
HOTE_OLLAMA = os.environ.get("OLLAMA_HOST", "http://localhost:11434")

CONSIGNE = (
    "Tu es un analyste SOC qui rédige la SYNTHÈSE EXÉCUTIVE d'un rapport "
    "d'audit pour un comité de direction. À partir du JSON de métriques "
    "fourni, écris UN paragraphe de 3 à 5 phrases, en français, chiffré, "
    "sobre, sans émoji, sans titre ni préambule. Ne renvoie que le "
    "paragraphe. Mets en avant : le rappel de détection et le nombre "
    "d'alertes réellement pertinentes, la couverture anti-phishing, puis "
    "le duo Isolation Forest + playbook SIEM. Si un chiffre manque, "
    "n'invente rien : oublie-le."
)


def ollama_disponible(timeout: float = 1.5) -> bool:
    """Probe le serveur Ollama local (léger : liste des modèles)."""
    import requests
    try:
        r = requests.get(f"{HOTE_OLLAMA}/api/tags", timeout=timeout)
        return r.status_code == 200
    except Exception:
        return False


def generer_resume_llm(metriques: dict, modele: str = MODELE_DEFAUT,
                       timeout: float = 60.0) -> str:
    """
    Appelle le moteur Ollama et retourne le paragraphe rédigé.

    Lève une RuntimeError explicite si le service est injoignable,
    indisponible ou si la réponse est vide.
    """
    import requests
    donnees = json.dumps(metriques, ensure_ascii=False)
    try:
        r = requests.post(
            f"{HOTE_OLLAMA}/api/generate",
            headers={"Content-Type": "application/json"},
            data=json.dumps({
                "model": modele,
                "prompt": f"{CONSIGNE}\n\nJSON : {donnees}",
                "stream": False,
                "options": {"temperature": 0.3, "num_predict": 350},
            }),
            timeout=timeout,
        )
        if r.status_code != 200:
            raise RuntimeError(
                f"Ollama a répondu HTTP {r.status_code} pour le modèle "
                f"'{modele}' (l'avez-vous tiré avec `ollama pull {modele}` ?).")
        texte = r.json().get("response", "").strip()
    except Exception as exc:
        raise RuntimeError(
            f"Impossible de joindre Ollama sur {HOTE_OLLAMA} ({exc}). "
            f"Moteur LLM indisponible — utilisez 'regles' ou 'auto'.")
    if not texte:
        raise RuntimeError("Réponse LLM vide (modèle jamais sorti de "
                           "paragraphe) — passez en 'regles'.")
    return texte


def moteur(metriques: dict, choix: str = "auto",
           modele: str = MODELE_DEFAUT) -> tuple[str, str]:
    """
    Point d'entrée unique des deux moteurs.

    Retourne (paragraphe, étiquette_du_moteur).
      - « llm » exige Ollama : lève RuntimeError s'il est injoignable
        (pas de repli silencieux — l'utilisateur a demandé explicitement).
      - « auto » : essaie Ollama puis retombe proprement sur le NLG
        (importé paresseusement pour éviter une dépendance circulaire).
    """
    def _nlg() -> tuple[str, str]:
        from generer_rapport import phrases
        return phrases(metriques), "NLG par règles (locale, déterministe)"

    if choix == "llm":
        if not ollama_disponible():
            raise RuntimeError(
                f"Ollama injoignable sur {HOTE_OLLAMA} — impossible en "
                f"--moteur llm. Utilisez --moteur auto (repli NLG) ou "
                f"regles.")
        return generer_resume_llm(metriques, modele=modele), \
            f"LLM local Ollama (« {modele} »)"

    if choix == "auto" and ollama_disponible():
        try:
            return generer_resume_llm(metriques, modele=modele), \
                f"LLM local Ollama (« {modele} »)"
        except RuntimeError:
            print("(Ollama joignable mais génération impossible → NLG par "
                  "règles par sécurité.)")

    return _nlg()


def main() -> None:
    try:
        sys.stdout.reconfigure(encoding="utf-8")
    except (AttributeError, ValueError):
        pass
    args = _parser()
    echantillon = {
        "nb_lot": 1032, "nb_alertes": 26, "vp": 26, "rappel": 1.0,
        "precision": 1.0, "nb_courriels": 600, "nb_hame": 180,
        "rappel_courriel": (1.0, 180), "iso_de": 11,
        "playbook_complement": 15,
    }
    t0 = time.time()
    texte, etiquette = moteur(echantillon, choix=args.moteur,
                              modele=args.modele)
    print(f"[{etiquette}] en {time.time() - t0:.1f} s")
    print(texte)


def _parser() -> argparse.Namespace:
    p = argparse.ArgumentParser(description=__doc__.splitlines()[2])
    p.add_argument("--moteur", choices=["regles", "llm", "auto"],
                   default="auto", help="Moteur de génération (défaut : auto).")
    p.add_argument("--modele", default=MODELE_DEFAUT,
                   help="Modèle Ollama à utiliser (défaut : llama3.2).")
    return p.parse_args()


if __name__ == "__main__":
    main()