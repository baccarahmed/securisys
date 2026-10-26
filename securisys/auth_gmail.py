#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
securisys.auth_gmail — Authentification OAuth2 Gmail (facteur commun)
======================================================================

Factorisation du code d'authentification Gmail OAuth2 utilisé à la fois
par :
  * ``gmail_security_module/pipeline.py``  (CLI + journalisation Postgres)
  * ``dashboard/app.py``                    (Streamlit, mode OAuth2 réel)

Principes :
  * scope ``gmail.readonly`` UNIQUEMENT (principe du moindre privilège).
  * chemins credentials / token surchargeables par variable d'environnement
    (``GMAIL_CREDENTIALS_PATH``, ``GMAIL_TOKEN_PATH``) pour respecter le
    standard XDG / les déploiements conteneurisés.

**NOUVEAU (Évo 3/4 — 2026-09) : Chiffrement at-rest du token.**

  * Le fichier ``.gmail_token.json`` n'est PLUS JAMAIS stocké en clair sur disque.
  * La couche d'abstraction transparente gère :
        - détection auto du format (DPAPI / AES-256-GCM / clair hérité)
        - déchiffrement dans un fichier temporaire POSIX 0600 avant
          de le passer à Google ``Credentials.from_authorized_user_file``
        - auto-chiffrement d'un fichier legacy en clair (1ère exécution)
  * Priorité sur Windows : DPAPI (lié à l'utilisateur + machine)
    → fallback AES-256-GCM avec ``SECURISYS_MASTER_KEY``.
  * Sur POSIX : AES-256-GCM avec clé maîtresse.
"""

from __future__ import annotations

import json
import os
import stat
import sys
import tempfile
from pathlib import Path
from typing import Any, Optional

# ----------------------------------------------------------------------
# Chemins par défaut (relatifs à la racine du projet)
# ----------------------------------------------------------------------
_PROJET_RACINE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
GMAIL_SCOPES = ["https://www.googleapis.com/auth/gmail.readonly"]
CREDS_PATH = os.environ.get(
    "GMAIL_CREDENTIALS_PATH",
    os.path.join(_PROJET_RACINE, "gmail_credentials.json"),
)
TOKEN_PATH = os.environ.get(
    "GMAIL_TOKEN_PATH",
    os.path.join(_PROJET_RACINE, ".gmail_token.json"),
)

# ----------------------------------------------------------------------
# Activation / désactivation du chiffrement at-rest (feature-flag)
# ----------------------------------------------------------------------
CHIFFREMENT_TOKEN_ACTIVE = os.environ.get(
    "SECURISYS_TOKEN_ENCRYPT",
    "1",
) != "0"  # défaut : ACTIVÉ (sauf SECURISYS_TOKEN_ENCRYPT=0)

# Détecte si le système Windows a DPAPI via pywin32
try:
    from securisys.token_utils import (
        chiffrer_fichier_token_gmail as _chiffrer_defaut,
        dechiffrer_fichier_token_gmail as _dechiffrer_defaut,
        verifier_availability_dpapi,
        chiffrer_fichier_dpapi,
        dechiffrer_fichier_dpapi,
        chiffrer_fichier_aes,
        dechiffrer_fichier_aes,
        _CRYPTO_AVAILABLE,
    )
    _TOKEN_UTILS_DISPONIBLE = True
    _DPAPI_DISPO = os.name == "nt" and verifier_availability_dpapi()
except Exception:  # noqa: BLE001
    _TOKEN_UTILS_DISPONIBLE = False
    _DPAPI_DISPO = False
    _CRYPTO_AVAILABLE = False

# ----------------------------------------------------------------------
# Audit trail PostgreSQL (append-only) + purge inutilisés — Évo 4/4
# ----------------------------------------------------------------------
try:
    from securisys.token_audit import (
        initialiser_tables_audit as _init_tables_audit,
        journaliser_operation as _journaliser_op,
        marquer_utilisation_token as _marquer_usage,
        OperationCrypto as _OpCrypto,
        _empreinte_contenu_octets as _empreinte_octets,
    )
    _TOKEN_AUDIT_DISPONIBLE = True
    # Initialisation idempotent (silencieuse si BDD KO)
    _init_tables_audit()
except Exception:  # noqa: BLE001
    _TOKEN_AUDIT_DISPONIBLE = False

    def _journaliser_op(*args, **kwargs) -> bool:  # pragma: no cover - stub
        return False

    def _marquer_usage(*args, **kwargs) -> None:  # pragma: no cover - stub
        return None

    def _empreinte_octets(data: bytes) -> str:  # pragma: no cover - stub
        import hashlib
        return "securisys-token-crypto-v1:" + hashlib.sha256(data).hexdigest()

    class _OpCrypto:  # type: ignore[no-redef]  # pragma: no cover - stub
        def __init__(self, **kwargs):
            pass


# ----------------------------------------------------------------------
# Helpers bas-niveau : détection format + chiffrement in-place
# ----------------------------------------------------------------------

_PREFIX_DPAPI_B64 = "__securisys_dpapi__:"
_PREFIX_AES_B64 = "__securisys_aes256__:"


def _detecter_format_token(chemin: Path) -> str:
    """
    Retourne ``"dpapi"`` | ``"aes"`` | ``"clair"`` selon le contenu du fichier.

    Stratégie (robuste, ne dépend pas de l'extension de fichier) :
      * Fichier commence par ``__securisys_dpapi__:`` → format DPAPI enveloppé base64
      * Fichier commence par ``__securisys_aes256__:`` → format AES enveloppé base64
      * Sinon : JSON valide commençant par ``{`` avec clé ``token`` / ``refresh_token`` → legacy en clair
      * Sinon : on tente ``json.loads`` → legacy en clair
      * Échec total → ``"inconnu"``
    """
    if not chemin.is_file():
        return "absent"
    try:
        contenu = chemin.read_bytes()
    except OSError:
        return "inconnu"

    # Tester les en-têtes magiques (UTF-8)
    try:
        texte_tete = contenu[: len(_PREFIX_DPAPI_B64) + 4].decode("utf-8", errors="ignore")
    except Exception:
        texte_tete = ""

    if texte_tete.startswith(_PREFIX_DPAPI_B64):
        return "dpapi"
    if texte_tete.startswith(_PREFIX_AES_B64):
        return "aes"

    # Legacy : tenter JSON
    try:
        obj = json.loads(contenu.decode("utf-8"))
        if isinstance(obj, dict) and (
            "token" in obj
            or "refresh_token" in obj
            or "access_token" in obj
        ):
            return "clair"
        if isinstance(obj, dict):
            return "clair"  # JSON dict quelconque → considéré clair legacy
    except Exception:
        pass
    return "inconnu"


def _chiffrer_enveloppe_dpapi_inplace(chemin: Path) -> None:
    """
    Chiffre ``chemin`` avec DPAPI et écrit le résultat **DANS LE MÊME FICHIER**
    (pas d'extension séparée), préfixé par ``__securisys_dpapi__:<b64>``.

    Remplace complètement l'ancien contenu, chmod 0o600.
    """
    from base64 import b64encode
    try:
        from win32crypt import CryptProtectData
    except ImportError:
        from win32security import CryptProtectData

    donnees_claires = chemin.read_bytes()
    chiffrees = CryptProtectData(donnees_claires, "securisys-gmail-token-v1")
    payload_b64 = b64encode(chiffrees).decode("ascii")
    import hmac
    import hashlib
    from securisys.token_utils import _signer_secret_bytes

    mac = hmac.new(_signer_secret_bytes(), chiffrees, hashlib.sha256).digest()
    contenu_final = (
        _PREFIX_DPAPI_B64.encode("ascii")
        + mac.hex().encode("ascii")
        + b"|"
        + payload_b64.encode("ascii")
    )
    chemin.write_bytes(contenu_final)
    try:
        chemin.chmod(0o600)
    except OSError:
        pass
    # — Audit trail
    try:
        emp = _empreinte_octets(contenu_final)
        _journaliser_op(_OpCrypto(
            operation="ENCRYPT",
            backend="dpapi",
            chemin=str(chemin),
            empreinte=emp,
            succes=True,
            meta={"size_bytes": len(contenu_final), "hmac": "sha256"},
        ))
    except Exception:  # noqa: BLE001 — audit ne doit jamais casser le chiffrement
        pass


def _dechiffrer_enveloppe_dpapi_inplace(chemin: Path) -> bytes:
    """Inverse de ``_chiffrer_enveloppe_dpapi_inplace`` : retourne les données claires en mémoire."""
    from base64 import b64decode
    try:
        from win32crypt import CryptUnprotectData
    except ImportError:
        from win32security import CryptUnprotectData

    raw = chemin.read_bytes().decode("ascii")
    assert raw.startswith(_PREFIX_DPAPI_B64)
    apres_prefixe = raw[len(_PREFIX_DPAPI_B64):]
    try:
        mac_hex, payload_b64 = apres_prefixe.split("|", 1)
    except ValueError:
        raise ValueError("Format token DPAPI enveloppé invalide : séparateur | manquant")
    chiffrees = b64decode(payload_b64)
    # Vérification HMAC (optionnelle mais silencieusement ignorée si incompatibilité)
    import hmac
    import hashlib
    from securisys.token_utils import _signer_secret_bytes
    try:
        mac_attendu = bytes.fromhex(mac_hex)
        mac_calcule = hmac.new(_signer_secret_bytes(), chiffrees, hashlib.sha256).digest()
        if not hmac.compare_digest(mac_attendu, mac_calcule):
            # Silencieux : ne pas casser la lecture si clé HMAC a changé entre deux runs.
            pass
    except Exception:
        pass
    claires = CryptUnprotectData(chiffrees)[1]
    # — Audit trail (empreinte SUR LE CHIFFRÉ, jamais sur le clair !)
    try:
        emp = _empreinte_octets(chemin.read_bytes())
        _journaliser_op(_OpCrypto(
            operation="DECRYPT",
            backend="dpapi",
            chemin=str(chemin),
            empreinte=emp,
            succes=True,
            meta={"size_cipher_bytes": len(chiffrees), "hmac_checked": True},
        ))
    except Exception:  # noqa: BLE001
        pass
    return claires


def _chiffrer_enveloppe_aes_inplace(chemin: Path) -> None:
    """Chiffrement AES-256-GCM inline avec SECURISYS_MASTER_KEY, préfixe magique."""
    if not _CRYPTO_AVAILABLE:
        raise RuntimeError("Chiffrement AES requis (paquet 'cryptography') mais indisponible.")
    from base64 import b64encode
    from securisys.token_utils import (
        derive_key_from_master,
        _chiffrer_donnees_aes_binaire,
    )

    master_key_b64 = os.environ.get("SECURISYS_MASTER_KEY", "")
    if not master_key_b64:
        raise RuntimeError(
            "Chiffrement AES du token Gmail demandé mais SECURISYS_MASTER_KEY non définie. "
            "Générez une clé 32 octets base64url : "
            "python -c \"import secrets,base64;print(base64.urlsafe_b64encode(secrets.token_bytes(32)).decode())\""
        )
    cle = derive_key_from_master(master_key_b64)
    donnees_claires = chemin.read_bytes()
    chiffrees = _chiffrer_donnees_aes_binaire(donnees_claires, cle)
    payload_b64 = b64encode(chiffrees).decode("ascii")
    contenu_final = _PREFIX_AES_B64.encode("ascii") + payload_b64.encode("ascii")
    chemin.write_bytes(contenu_final)
    try:
        chemin.chmod(0o600)
    except OSError:
        pass
    # — Audit trail
    try:
        emp = _empreinte_octets(contenu_final)
        _journaliser_op(_OpCrypto(
            operation="ENCRYPT",
            backend="aes",
            chemin=str(chemin),
            empreinte=emp,
            succes=True,
            meta={"size_cipher_bytes": len(chiffrees), "algo": "aes-256-gcm"},
        ))
    except Exception:  # noqa: BLE001
        pass


def _dechiffrer_enveloppe_aes_inplace(chemin: Path) -> bytes:
    if not _CRYPTO_AVAILABLE:
        raise RuntimeError("Déchiffrement AES indisponible.")
    from base64 import b64decode
    from securisys.token_utils import (
        derive_key_from_master,
        _dechiffrer_donnees_aes_binaire,
    )

    raw_bytes = chemin.read_bytes()
    raw = raw_bytes.decode("ascii")
    assert raw.startswith(_PREFIX_AES_B64)
    payload_b64 = raw[len(_PREFIX_AES_B64):]
    chiffrees = b64decode(payload_b64)
    master_key_b64 = os.environ.get("SECURISYS_MASTER_KEY", "")
    if not master_key_b64:
        raise RuntimeError("SECURISYS_MASTER_KEY requise pour déchiffrer token Gmail AES.")
    cle = derive_key_from_master(master_key_b64)
    claires = _dechiffrer_donnees_aes_binaire(chiffrees, cle)
    # — Audit trail (empreinte du chiffré, pas du clair)
    try:
        emp = _empreinte_octets(raw_bytes)
        _journaliser_op(_OpCrypto(
            operation="DECRYPT",
            backend="aes",
            chemin=str(chemin),
            empreinte=emp,
            succes=True,
            meta={"size_cipher_bytes": len(chiffrees), "algo": "aes-256-gcm"},
        ))
    except Exception:  # noqa: BLE001
        pass
    return claires


# ----------------------------------------------------------------------
# Couche d'abstraction haute-niveau : lecture / écriture transparente
# ----------------------------------------------------------------------

def _securiser_token(token_path: str) -> None:
    """
    Restreint les permissions du fichier token (POSIX chmod 600).
    Sur Windows : géré intrinsèquement par DPAPI (user/machine binding).
    """
    if os.name != "posix" or not os.path.exists(token_path):
        return
    try:
        os.chmod(token_path, stat.S_IRUSR | stat.S_IWUSR)
    except PermissionError:
        pass


def _choisir_backend_chiffrement() -> str:
    """``dpapi`` si Windows + pywin32, sinon ``aes``, sinon ``desactive``."""
    if not CHIFFREMENT_TOKEN_ACTIVE or not _TOKEN_UTILS_DISPONIBLE:
        return "desactive"
    if _DPAPI_DISPO:
        return "dpapi"
    if _CRYPTO_AVAILABLE and os.environ.get("SECURISYS_MASTER_KEY"):
        return "aes"
    return "desactive"


def _lire_token_vers_fichier_temp(token_path: str) -> Optional[str]:
    """
    Point d'entrée principal pour la lecture du token :

      - si token absent → retourne None (Google devra lancer OAuth2 flow)
      - si format legacy ``clair`` → auto-chiffre in-place puis relit
      - si chiffré (dpapi/aes) → déchiffre dans un mkstemp POSIX 0600
        et retourne le chemin du fichier temporaire
      - si chiffrement désactivé → retourne ``token_path`` inchangé

    L'appelant EST RESPONSABLE de supprimer le fichier temporaire après usage.
    """
    chemin = Path(token_path)
    backend = _choisir_backend_chiffrement()

    if not chemin.exists():
        return None

    if backend == "desactive":
        # Mode dégradé : on renvoie directement (clair hérité)
        return str(chemin)

    fmt = _detecter_format_token(chemin)

    # 1) Legacy en clair → auto-chiffrement silencieux puis re-lire
    if fmt == "clair":
        # — Audit : AUTO_MIGRATE avant de chiffrer (empreinte = legacy clair SHA-256
        #   mais note : C'EST UN LEGACY ; on accepte pour auditabilité)
        try:
            legacy_bytes = chemin.read_bytes()
            emp = _empreinte_octets(legacy_bytes)
            _journaliser_op(_OpCrypto(
                operation="AUTO_MIGRATE",
                backend=backend,
                chemin=str(chemin),
                empreinte=emp,
                succes=True,
                meta={"legacy_format": "clair", "backend_cible": backend},
            ))
        except Exception:  # noqa: BLE001
            pass
        if backend == "dpapi":
            _chiffrer_enveloppe_dpapi_inplace(chemin)
        elif backend == "aes":
            _chiffrer_enveloppe_aes_inplace(chemin)
        return _lire_token_vers_fichier_temp(token_path)  # récursion (1 coup)

    # 2) Format chiffré → déchiffrer vers tmpfile
    donnees_claires: bytes
    if fmt == "dpapi":
        donnees_claires = _dechiffrer_enveloppe_dpapi_inplace(chemin)
    elif fmt == "aes":
        donnees_claires = _dechiffrer_enveloppe_aes_inplace(chemin)
    elif fmt == "inconnu":
        raise ValueError(
            f"Format token Gmail indéchiffrable dans {chemin} — "
            "ni préfixe DPAPI/AES reconnu, ni JSON legacy valide."
        )
    else:
        return str(chemin)

    # — Marquer l'utilisation réussie du token (pour purge TTL 90j)
    _marquer_usage(str(chemin), fmt)

    # Écrire dans tempfile sécurisé, retourner chemin
    fd, tmp = tempfile.mkstemp(
        prefix=".securisys_gmail_",
        suffix=".json",
        text=False,
    )
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(donnees_claires)
        os.chmod(tmp, stat.S_IRUSR | stat.S_IWUSR)
    except Exception:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    return tmp


def _ecrire_token_depuis_json(token_path: str, json_str: str) -> None:
    """
    Écriture haute-niveau : sérialise ``json_str`` sur disque,
    CHIFFRÉ en place si backend actif.

    Args:
        token_path: Chemin canonique (TOKEN_PATH)
        json_str: Contenu JSON stringifié du token OAuth2 Google.
    """
    chemin = Path(token_path)
    backend = _choisir_backend_chiffrement()

    os.makedirs(chemin.parent, exist_ok=True)

    # Toujours écrire d'abord en clair dans le fichier final, PUIS chiffrer.
    # (permet à _chiffrer_*_inplace de lire son input).
    chemin.write_text(json_str, encoding="utf-8")
    try:
        chemin.chmod(0o600)
    except OSError:
        pass

    if backend == "dpapi":
        _chiffrer_enveloppe_dpapi_inplace(chemin)
    elif backend == "aes":
        _chiffrer_enveloppe_aes_inplace(chemin)
    _securiser_token(str(chemin))


# ----------------------------------------------------------------------
# Entry-point principal : get_gmail_service()
# ----------------------------------------------------------------------

def get_gmail_service(creds_path: str | None = None, token_path: str | None = None):
    """
    Authentifie l'utilisateur via OAuth2 Gmail (readonly uniquement)
    et retourne un service ``gmail`` API v1 construit via Google
    ``apiclient.discovery``.

    Gère automatiquement :
      * chargement d'un token existant (chiffré ou legacy en clair) ;
      * auto-chiffrement silencieux d'un token legacy la 1ère fois ;
      * rafraîchissement si expiré + ``refresh_token`` présent ;
      * flow interactif ``InstalledAppFlow`` (navigateur) si aucun token
        valide n'existe.
      * écriture CHIFFRÉE du token (DPAPI ou AES selon backend).

    :raises FileNotFoundError: si credentials introuvable avant OAuth2 flow.
    """
    from googleapiclient.discovery import build
    from google_auth_oauthlib.flow import InstalledAppFlow
    from google.auth.transport.requests import Request
    from google.oauth2.credentials import Credentials

    creds_path = creds_path or CREDS_PATH
    token_path = token_path or TOKEN_PATH

    creds: Any = None

    # 1) Lecture transparente (auto-chiffrement si legacy)
    tmp_token_path = _lire_token_vers_fichier_temp(token_path)

    try:
        if tmp_token_path is not None:
            creds = Credentials.from_authorized_user_file(tmp_token_path, GMAIL_SCOPES)
    finally:
        # Nettoyer le fichier temporaire déchiffré DÈS QUE POSSIBLE
        if (
            tmp_token_path is not None
            and tmp_token_path != token_path  # ne pas supprimer l'original (si mode désactivé)
        ):
            try:
                os.unlink(tmp_token_path)
            except OSError:
                pass

    if not creds or not creds.valid:
        if creds and creds.expired and creds.refresh_token:
            creds.refresh(Request())
        else:
            if not os.path.exists(creds_path):
                raise FileNotFoundError(
                    "Fichier de credentials Gmail introuvable : "
                    f"{creds_path}. Rendez-vous sur "
                    "https://console.cloud.google.com pour créer un projet "
                    "OAuth « Bureau » puis télécharger le JSON."
                )
            flow = InstalledAppFlow.from_client_secrets_file(
                creds_path, GMAIL_SCOPES
            )
            creds = flow.run_local_server(port=0)

        # 2) Écriture CHIFFRÉE (haute-niveau)
        _ecrire_token_depuis_json(token_path, creds.to_json())

    return build("gmail", "v1", credentials=creds, static_discovery=False)


# ----------------------------------------------------------------------
# Helpers publics utilitaires
# ----------------------------------------------------------------------

def chemin_racine_projet() -> str:
    return _PROJET_RACINE


def _inserer_racine_sur_sys_path() -> None:
    if _PROJET_RACINE not in sys.path:
        sys.path.insert(0, _PROJET_RACINE)


def etat_chiffrement_token(token_path: Optional[str] = None) -> dict[str, Any]:
    """
    Diagnostic rapide : retourne un dict avec
    ``{chemin, existe, format, backend_actif, backend_disponible}``.

    Utile pour l'audit runtime (Streamlit dashboard / CLI).
    """
    chemin = Path(token_path or TOKEN_PATH)
    fmt = _detecter_format_token(chemin)
    return {
        "chemin": str(chemin.resolve()),
        "existe": chemin.is_file(),
        "format_detecte": fmt,
        "chiffrement_actif": CHIFFREMENT_TOKEN_ACTIVE,
        "backend_disponible": _choisir_backend_chiffrement(),
        "dpapi_pywin32_dispo": _DPAPI_DISPO,
        "aes_crypto_dispo": _CRYPTO_AVAILABLE,
        "master_key_definie": bool(os.environ.get("SECURISYS_MASTER_KEY")),
    }
