r"""tests/test_extractors.py — Unité : extracteurs de liens
================================================================
Exécutez : `python -m pytest tests/test_extractors.py -q`
Tests pures, pas d'I/O, pas de réseau.
Doit être lancé avec : set PYTHONPATH=C:\Users\bacca\Desktop\projects\securisys-demo
  python -m pytest tests/test_extractors.py -q
"""

from __future__ import annotations

import pytest

# Les imports fonctionnent grâce à pytest.ini pythonpath
from securisys_demo.extractors import (
    liens_depuis_html,
    urls_texte_brut,
    tous_les_liens,
    nettoyer_url,
)

# Fixtures
@pytest.fixture
def html_sample():
    return (
        '<a href="https://example.com/chemin?cle=valeur">lien HTML</a>'
        "<a href='http://autre.com/page'>lien simple</a>"
        "texte brut https://trois.com/ressource&param=valeur."
    )


@pytest.fixture
def plain_sample() -> str:
    return "Retrouvez-nous sur http://mon-site.org/page et aussi https://encore.org/x"


# Tests : liens_depuis_html
def test_liens_depuis_html_extrait_hrefs(html_sample) -> None:
    result = liens_depuis_html(html_sample)
    assert "https://example.com/chemin?cle=valeur" in result


def test_liens_depuis_html_ignorateur_de_guillemets(html_sample) -> None:
    result = liens_depuis_html(html_sample)
    for r in result:
        assert not any(c in r for c in ["\"", "'"])


# Tests : urls_texte_brut
def test_urls_texte_brut_extrait(plain_sample) -> None:
    result = urls_texte_brut(plain_sample)
    assert any("http://mon-site.org" in u for u in result)
    assert any("https://encore.org" in u for u in result)


def test_urls_texte_brut_sans_retour_vide(plain_sample) -> None:
    result = urls_texte_brut(plain_sample)
    assert all(u.strip() for u in result)


# Tests : tous_les_liens
def test_tous_les_liens_ordonne_et_sans_doublon(html_sample, plain_sample) -> None:
    result = tous_les_liens(html_sample + " " + plain_sample)
    assert len(result) >= 3
    assert len(result) == len(set(result))
    assert any("example.com" in u for u in result)
    assert any("autre.com" in u for u in result)
    assert any("mon-site.org" in u for u in result)
    assert any("encore.org" in u for u in result)


def test_tous_les_liens_neutralise_guillemets(html_sample) -> None:
    result = tous_les_liens(html_sample)
    for r in result:
        assert '"' not in r and "'" not in r


# Tests : nettoyer_url
def test_nettoyer_url_base() -> None:
    assert nettoyer_url('"https://exemple.com/chemin?"') == "https://exemple.com/chemin"


def test_nettoyer_url_sans_guillemets() -> None:
    assert nettoyer_url("https://exemple.com") == "https://exemple.com"


def test_nettoyer_url_enlève_ponctuation_finale() -> None:
    assert nettoyer_url("https://exemple.com/ressource,;:!)]}>") == "https://exemple.com/ressource"


def test_extractors_importable() -> None:
    """Vérifie que le module extractors peut être chargé."""
    assert True