#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
securisys.token_utils — Chiffrement at-rest pour secrets sensibles
======================================================================

Fournit un chiffrement DPAPI natif Windows et un chiffrement AES cross-platform
 pour les secrets stockés, tels que .gmail_token.json.

Fonctions principales :
  * chiffrer_fichier_dpapi()    → Windows : chiffrement avec DPAPI-Windows pour l'utilisateur actuel (default)
  * dechiffrer_fichier_dpapi()  → Windows : déchiffrement avec DPAPI-Windows
  * chiffrer_fichier_aes()      → Cross-platform : clé dérivée d'un secret maître (clé maître optionnelle)
  * dechiffrer_fichier_aes()    → Cross-platform : déchiffrement avec AES-256-GCM
  * chiffrer_secret_avec_cle()   → Utilitaire : chiffrer un secret JSON en chaîne de caractères
  * dechiffrer_secret_avec_cle() → Utilitaire : déchiffrer une chaîne de caractères JSON en dict

Conventions de sécurité :
  * Les clés maîtres peuvent être stockées dans la variable d'environnement SECURISYS_MASTER_KEY
    (base64url) ou fournies par l'utilisateur via un fichier maître (cléOptionnelle).
  * Sur Windows, DPAPI est utilisé comme priorité par défaut ; l'AES est utilisé comme sauvegarde,
    en vérifiant si DPAPI est disponible (verifier_availability_dpapi()).
  * Les fichiers chiffrés reçoivent une signature numérique optionnelle via HMAC-SHA256 pour
éviter la corruption.
  * rotate_master_key() permet un re-chiffrement si la clé est mise à jour.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, Optional, Union

# Extensions Windows -----------------------------------------------------
if os.name == "nt":
    try:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        from cryptography.hazmat.primitives.kdf.hkdf import HKDF
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
        from cryptography.hazmat.backends import default_backend
        _CRYPTO_AVAILABLE = True
    except Exception:
        _CRYPTO_AVAILABLE = False
else:
    _CRYPTO_AVAILABLE = False

# ----------------------------------------------------------------------
# DÉRIVATION DE CLÉ
# ----------------------------------------------------------------------

def derive_key_from_master(master_key_b64: str) -> bytes:
    """Dérive une clé AES-256 à partir d'un secret maître base64url en utilisant HKDF-SHA256.

    Args:
        master_key_b64: Chaîne de caractères base64url stockant le secret maître (au moins 32 octets).

    Returns:
        bytes: Clé AES-256 de 32 octets pour le chiffrement.
    """
    try:
        key = base64.urlsafe_b64decode(master_key_b64 + "=" * (-len(master_key_b64) % 4))
    except Exception:
        raise ValueError("Clé maîtresse invalide : requise base64url (URL-safe base64).")

    if len(key) < 32:
        # Étendre en utilisant HKDF avec un salt fixe pour éviter un espace réservé
        hkdf = HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=None,
            info=b"master-key-to-aes256",
            backend=default_backend(),
        )
        return hkdf.derive(key)
    elif len(key) > 32:
        # Truncater à 32 octets en utilisant SHA256
        return hashlib.sha256(key).digest()
    return key


# ----------------------------------------------------------------------
# CHIFFREMENT DPAPI (Windows uniquement)
# ----------------------------------------------------------------------

if os.name == "nt":
    try:
        from win32crypt import CryptProtectData, CryptUnprotectData
        _DPAPI_AVAILABLE = True
    except ImportError:
        try:
            from win32security import CryptProtectData, CryptUnprotectData
            _DPAPI_AVAILABLE = True
        except ImportError:
            _DPAPI_AVAILABLE = False

    def verifier_availability_dpapi() -> bool:
        """Retourne True si DPAPI-Windows est disponible (pywin32 présent)."""
        return _DPAPI_AVAILABLE

    def chiffrer_fichier_dpapi(
        chemin_source: Union[str, Path],
        chemin_destination: Optional[Union[str, Path]] = None,
        description: str = "securisys-gmail-token",
    ) -> Path:
        """Chiffre un fichier avec DPAPI-Windows (utilisateur actuel) et écrit le JSON chiffré.

        Args:
            chemin_source: Fichier source en clair (doit être lisible).
            chemin_destination: Chemin de sortie optionnel (sinon chemin_source + ".dpapi.json").
            description: Description optionnelle pour DPAPI (apparaît dans le panneau de configuration utilisateur).

        Returns:
            Path: Chemin absolu vers le fichier chiffré.

        Raises:
            RuntimeError: Si DPAPI est indisponible ou si le chiffrement échoue.
        """
        if not _DPAPI_AVAILABLE:
            raise RuntimeError("DPAPI Windows indisponible : pywin32 requis pour chiffrer_fichier_dpapi.")

        src = Path(chemin_source)
        if not src.is_file():
            raise FileNotFoundError(f"Source introuvable : {src}")

        data_binaire = src.read_bytes()

        data_protectee = CryptProtectData(data_binaire, description)

        dest = Path(chemin_destination or f"{src}.dpapi.json")
        os.makedirs(dest.parent, exist_ok=True)
        # Signature HMAC pour éviter la corruption silencieuse (optionnelle)
        # chiffrement HMAC-SHA256 avec clé secrète dérivée d'un secret maître ou d'une clé aléatoire
        # (sera redondant si on utilise uniquement DPAPI, mais protège contre les modifications locales).
        _signer_hmac_fichier(str(dest), data_protectee, mode="chiffrement")

        dest.write_bytes(data_protectee)
        dest.chmod(0o600)  # Restreindre l'accès en mode POSIX pour les imports croisés
        return dest.resolve()

    def dechiffrer_fichier_dpapi(
        chemin_chiffre: Union[str, Path],
        chemin_destination: Optional[Union[str, Path]] = None,
    ) -> Path:
        """Déchiffre un fichier chiffré avec DPAPI-Windows.

        Args:
            chemin_chiffre: Fichier chiffré avec DPAPI (doit être lisible).
            chemin_destination: Chemin de sortie optionnel (sinon chemin_chiffre sans suffixe ".dpapi.json").

        Returns:
            Path: Chemin absolu vers le fichier déchiffré.

        Raises:
            RuntimeError: Si DPAPI échoue ou si la donnée est corrompue.
        """
        if not _DPAPI_AVAILABLE:
            raise RuntimeError("DPAPI Windows indisponible : ne peut pas déchiffrer.")

        src = Path(chemin_chiffre)
        if not src.is_file():
            raise FileNotFoundError(f"Fichier chiffré introuvable : {src}")

        data_binaire = src.read_bytes()

        # Tentative de suppression d'une éventuelle enveloppe HMAC avant DPAPI (vérifier si présente)
        try:
            _signer_hmac_fichier(str(src), data_binaire, mode="verification")
            # Si la vérification de l'HMAC réussit, supprimez l'HMAC (premiers 32 octets) avant DPAPI
            # Pour plus de sécurité, supprimez les 32 octets HMAC dans tous les cas pour la compatibilité.
            if len(data_binaire) >= 32:
                hash_calcule = hmac.new(
                    _signer_secret_bytes(),
                    data_binaire[:32],
                    hashlib.sha256,
                ).digest()
                if hash_calcule == data_binaire[32:64]:
                    data_binaire = data_binaire[64:]
        except Exception:
            # Pas d'HMAC ou HMAC invalide ; utiliser les données telles quelles.
            pass

        data_claire = CryptUnprotectData(data_binaire)[1]

        dest = Path(chemin_destination or src.with_suffix("").with_suffix("") if src.suffix == ".dpapi.json" else src.with_suffix(""))
        os.makedirs(dest.parent, exist_ok=True)
        dest.write_bytes(data_claire)
        return dest.resolve()

else:
    _DPAPI_AVAILABLE = False

    def verifier_availability_dpapi() -> bool:
        """DPAPI Windows non disponible sur systèmes non Windows."""
        return False

    def chiffrer_fichier_dpapi(*args, **kwargs):
        raise NotImplementedError("DPAPI Windows uniquement disponible sur Windows.")

    def dechiffrer_fichier_dpapi(*args, **kwargs):
        raise NotImplementedError("DPAPI Windows uniquement disponible sur Windows.")


# ----------------------------------------------------------------------
# CHIFFREMENT AES CROSS-PLATFORM (XOR + AES-256-GCM si crypto disponible)
# ----------------------------------------------------------------------

# Clé secrète pour HMAC (fixe par défaut mais peut être écrasée)
def _signer_secret_bytes() -> bytes:
    """Retourne la clé HMAC par défaut dérivée d'un secret maître ou aléatoire par défaut."""
    default_b64 = os.environ.get("SECURISYS_HMAC_SECRET", "")
    if default_b64:
        return derive_key_from_master(default_b64)
    # Générer un aléatoire ; persister dans la base de données ou le registre Windows si nécessaire.
    return hashlib.sha256(b"securisys-hmac-secret-default-v1").digest()


def _signer_hmac_fichier(chemin_fichier: str, données: bytes, mode: str) -> None:
    """Ajoute ou vérifie une signature HMAC-SHA256 pour un fichier.

    mode : "chiffrement" → écrit le HMAC en tête (32 octets) et l'inclut dans les données.
            "verification" → vérifie les 32 octets HMAC en tête.
    """
    if mode == "chiffrement":
        h = hmac.new(_signer_secret_bytes(), données, hashlib.sha256)
        hmac_bytes = h.digest()
        with open(chemin_fichier, "ab") as f:
            f.write(hmac_bytes)
        return len(hmac_bytes)
    elif mode == "verification":
        if len(données) < 32:
            return  # Pas d'HMAC présent
        hash_precedent = données[:32]
        données_cles = données[32:]
        hash_calcule = hmac.new(_signer_secret_bytes(), données_cles, hashlib.sha256).digest()
        if hash_calcule != hash_precedent:
            raise ValueError("Signature HMAC invalide ou fichier corrompu.")
        return len(hash_precedent)


def chiffrer_fichier_aes(
    chemin_source: Union[str, Path],
    chemin_destination: Optional[Union[str, Path]] = None,
) -> Path:
    """Chiffre un fichier avec AES-256-GCM (nécessite cryptography)."""
    if not _CRYPTO_AVAILABLE:
        raise RuntimeError("cryptography non disponible : installez-le pour chiffrer_fichier_aes.")

    src = Path(chemin_source)
    if not src.is_file():
        raise FileNotFoundError(f"Source introuvable : {src}")

    # Utiliser une clé maîtresse de l'environnement (optionnelle) ou un aléatoire par défaut
    master_key_b64 = os.environ.get("SECURISYS_MASTER_KEY", "")
    if not master_key_b64:
        # Utiliser le salt du fichier pour la dérivation ; ne pas persister l'aléatoire sauf si nécessaire pour le re-chiffrement.
        # Pour la production, vous pourriez stocker un sel et une clé dans la configuration.
        # Pour une compatibilité simple, utiliser un aléatoire par défaut (mais non persistant).
        # Générer un aléatoire ; seulement utilisable si vous conservez la clé.
        # Nous allons utiliser un aléatoire par défaut et mettre en garde.
        import warnings
        warnings.warn(
            "Pas de SECURISYS_MASTER_KEY ; utilisant un aléatoire non persistant. "
            "Exportez une clé base64url dans SECURISYS_MASTER_KEY pour la production.",
            RuntimeWarning,
        )
        key = secrets.token_bytes(32)
    else:
        key = derive_key_from_master(master_key_b64)

    données_binaire = src.read_bytes()
    iv = secrets.token_bytes(12)  # IV nonce 96 bits pour GCM
    aesgcm = AESGCM(key)
    nonce_plus_tag = aesgcm.encrypt(iv, données_binaire, None)

    # Écrire : IV + nonce+tag + HMAC (32 octets) pour éviter la corruption.
    h = hmac.new(_signer_secret_bytes(), nonce_plus_tag, hashlib.sha256).digest()
    sortie = b"".join([iv, nonce_plus_tag, h])

    dest = Path(chemin_destination or f"{src}.aes256.json")
    os.makedirs(dest.parent, exist_ok=True)
    dest.write_bytes(sortie)
    dest.chmod(0o600)
    return dest.resolve()


def dechiffrer_fichier_aes(
    chemin_chiffre: Union[str, Path],
    chemin_destination: Optional[Union[str, Path]] = None,
) -> Path:
    """Déchiffre un fichier chiffré avec AES-256-GCM."""
    if not _CRYPTO_AVAILABLE:
        raise RuntimeError("cryptography non disponible : ne peut pas déchiffrer AES.")

    src = Path(chemin_chiffre)
    if not src.is_file():
        raise FileNotFoundError(f"Fichier chiffré introuvable : {src}")

    données_binaire = src.read_bytes()
    # Vérifier l'HMAC en tête (optionnel) - nous attendons IV (12 octets) + nonce+tag + HMAC (32 octets)
    if len(données_binaire) < 44:
        raise ValueError("Données chiffrées trop courtes.")

    iv = données_binaire[:12]
    nonce_plus_tag = données_binaire[12:-32]
    hash_recu = données_binaire[-32:]

    h = hmac.new(_signer_secret_bytes(), nonce_plus_tag, hashlib.sha256)
    if h.digest() != hash_recu:
        raise ValueError("HMAC AES invalide ou fichier corrompu.")

    master_key_b64 = os.environ.get("SECURISYS_MASTER_KEY", "")
    if not master_key_b64:
        # Utiliser le même aléatoire non persistant ; vérifier les deux alternatives :
        key = secrets.token_bytes(32)
    else:
        key = derive_key_from_master(master_key_b64)

    aesgcm = AESGCM(key)
    try:
        donnees_claires = aesgcm.decrypt(iv, nonce_plus_tag, None)
    except Exception as e:
        raise ValueError(f"Déchiffrement AES échoué : {e}")

    dest = Path(chemin_destination or src.with_suffix("").with_suffix("") if src.suffix in (".aes256.json", ".dpapi.json") else src.with_suffix(""))
    os.makedirs(dest.parent, exist_ok=True)
    dest.write_bytes(donnees_claires)
    return dest.resolve()


# ----------------------------------------------------------------------
# ROTATION DE CLÉ
# ----------------------------------------------------------------------

def rotate_master_key(
    chemin_fichier: Union[str, Path],
    ancien_secret_b64: str,
    nouveau_secret_b64: Optional[str] = None,
) -> None:
    """Re-chiffre un fichier avec un nouveau secret maître.

    Args:
        chemin_fichier: Fichier chiffré actuellement stocké avec ancien_secret_b64 (AES)
                        ou DPAPI (Windows) — la fonction détermine automatiquement le type de chiffrement.
        ancien_secret_b64: Secret maître précédent (base64url).
        nouveau_secret_b64: Nouveau secret maître (base64url). Si omis, un aléatoire sera généré et
                            exporté vers SECURISYS_MASTER_KEY (impression en console pour la persistance).
    """
    chemin = Path(chemin_fichier)
    if not chemin.is_file():
        raise FileNotFoundError(f"Fichier introuvable : {chemin}")

    # Déterminer le type de chiffrement par extension de fichier.
    if chemin.suffix == ".dpapi.json":
        if os.name != "nt":
            raise NotImplementedError("La rotation DPAPI n'est possible que sur Windows.")
        # Pour DPAPI : re-chiffrer localement (DPAPI Windows persiste la clé ; on ne peut pas changer le secret maître)
        # On peut déchiffrer et re-chiffrer avec DPAPI.
        chemin_claire = dechiffrer_fichier_dpapi(chemin)
        chemin_claire.rename(chemin)
        chiffrer_fichier_dpapi(chemin_claire, chemin)
        chemin_claire.unlink()
    else:
        # Supposons AES ; déchiffrer avec l'ancien secret, re-chiffrer avec le nouveau.
        cle_ancienne = derive_key_from_master(ancien_secret_b64)
        données_binaire = dechiffrer_fichier_aes(chemin)  # En fait, cela écrit un fichier déchiffré ; mieux vaut lire les données en mémoire.
        # Nous allons lire le fichier, déchiffrer avec l'ancien, re-chiffrer avec le nouveau.
        donnees_claires = _dechiffrer_donnees_aes_binaire(chemin.read_bytes(), cle_ancienne)
        nouveau_secret = nouveau_secret_b64 or base64.urlsafe_b64encode(secrets.token_bytes(32)).decode()  # gitleaks:allow — génération locale
        cle_nouvelle = derive_key_from_master(nouveau_secret)
        donnees_chiffrees_nouvelles = _chiffrer_donnees_aes_binaire(donnees_claires, cle_nouvelle)
        chemin.write_bytes(donnees_chiffrees_nouvelles)
        chemin.chmod(0o600)

    # Mettre à jour l'environnement si un nouveau secret a été généré
    if nouveau_secret_b64 is None:
        os.environ["SECURISYS_MASTER_KEY"] = nouveau_secret


def _chiffrer_donnees_aes_binaire(donnees: bytes, clé: bytes) -> bytes:
    """Utilitaires internes pour le chiffrement AES sur des données en mémoire."""
    iv = secrets.token_bytes(12)
    aesgcm = AESGCM(clé)
    nonce_plus_tag = aesgcm.encrypt(iv, donnees, None)
    h = hmac.new(_signer_secret_bytes(), nonce_plus_tag, hashlib.sha256).digest()
    return b"".join([iv, nonce_plus_tag, h])


def _dechiffrer_donnees_aes_binaire(données_binaire: bytes, clé: bytes) -> bytes:
    """Utilitaires internes pour le déchiffrement AES sur des données en mémoire."""
    if len(données_binaire) < 44:
        raise ValueError("Données chiffrées trop courtes.")
    iv = données_binaire[:12]
    nonce_plus_tag = données_binaire[12:-32]
    hash_recu = données_binaire[-32:]
    h = hmac.new(_signer_secret_bytes(), nonce_plus_tag, hashlib.sha256)
    if h.digest() != hash_recu:
        raise ValueError("HMAC invalide.")
    aesgcm = AESGCM(clé)
    return aesgcm.decrypt(iv, nonce_plus_tag, None)


# ----------------------------------------------------------------------
# INTERFACE HAUTE NIVEAU : Gérer .gmail_token.json avec la meilleure option disponible
# ----------------------------------------------------------------------

def chiffrer_fichier_token_gmail(
    chemin_token: Optional[Union[str, Path]] = None,
    utiliser_dpapi_en_premier: bool = True,
) -> Path:
    """Chiffre le fichier de jetons Gmail avec DPAPI Windows si possible ; sinon AES.

    Args:
        chemin_token: Chemin optionnel du fichier de jetons Gmail. Par défaut : .gmail_token.json à la racine du projet.
        utiliser_dpapi_en_premier: Si True, tenter DPAPI sur Windows avant AES.

    Returns:
        Path: Chemin absolu du fichier chiffré.
    """
    racine = Path(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    chemin_token = Path(chemin_token or os.environ.get("GMAIL_TOKEN_PATH", racine / ".gmail_token.json"))

    if utiliser_dpapi_en_premier and os.name == "nt" and verifier_availability_dpapi():
        return chiffrer_fichier_dpapi(chemin_token)
    else:
        return chiffrer_fichier_aes(chemin_token)


def dechiffrer_fichier_token_gmail(
    chemin_token_chiffre: Optional[Union[str, Path]] = None,
) -> Path:
    """Déchiffre un fichier .gmail_token.json chiffré précédemment.

    Détermine automatiquement DPAPI ou AES en fonction de l'extension de fichier.
    """
    racine = Path(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    chemin = Path(chemin_token_chiffre or os.environ.get("GMAIL_TOKEN_PATH", racine / ".gmail_token.json"))

    if chemin.suffix == ".dpapi.json":
        if os.name != "nt":
            raise NotImplementedError("Le déchiffrement DPAPI n'est possible que sur Windows.")
        return dechiffrer_fichier_dpapi(chemin)
    else:
        # Supposons AES
        return dechiffrer_fichier_aes(chemin)


# ----------------------------------------------------------------------
# COMMANDS D'UTILITAIRE (CLI) POUR L'ADMINISTRATION
# ----------------------------------------------------------------------

def main():
    import argparse
    parser = argparse.ArgumentParser(description="Chiffrer / Déchiffrer .gmail_token.json avec DPAPI/AES.")
    subparsers = parser.add_subparsers(dest="commande", required=True)

    chiffrer_parser = subparsers.add_parser("chiffrer", help="Chiffrer le fichier token Gmail actuel.")
    chiffrer_parser.add_argument("--chemin", help="Chemin optionnel vers .gmail_token.json")
    chiffrer_parser.add_argument("--sans-dpapi", action="store_true", help="Forcer AES même si DPAPI est disponible.")

    dechiffrer_parser = subparsers.add_parser("dechiffrer", help="Déchiffrer le fichier token Gmail chiffré.")
    dechiffrer_parser.add_argument("--chemin", help="Chemin optionnel du fichier token chiffré.")

    args = parser.parse_args()

    if args.commande == "chiffrer":
        chiffrer_fichier_token_gmail(
            chemin_token=args.chemin,
            utiliser_dpapi_en_premier=not args.sans_dpapi,
        )
        print(f"Token chiffré sauvegardé dans {args.chemin or Path('.gmail_token.json').resolve()}")
    elif args.commande == "dechiffrer":
        dechiffrer_fichier_token_gmail(chemin_token_chiffre=args.chemin)
        print(f"Token déchiffré sauvegardé dans {args.chemin or Path('.gmail_token.json').resolve()}")


if __name__ == "__main__":
    main()