"""Settings read from the .env file in the project root (thesis-dapp/.env)."""

import os
from pathlib import Path
from urllib.parse import urlparse

from dotenv import load_dotenv

PROJECT_ROOT = Path(__file__).resolve().parents[2]    # backend/app/config.py -> thesis-dapp
load_dotenv(PROJECT_ROOT / ".env")


def pinata_jwt() -> str:
    return os.environ.get("PINATA_JWT", "")


DEFAULT_GATEWAY = "https://ipfs.io/ipfs"


def ipfs_gateway() -> str:
    """Base URL used to download by CID. Set IPFS_GATEWAY in .env to use your own Pinata gateway.

    Forgiving on purpose: an empty value falls back to the default, a missing https:// is added,
    and a bare domain (my-name.mypinata.cloud) gets /ipfs appended.
    """
    value = os.environ.get("IPFS_GATEWAY", "").strip().rstrip("/")
    if not value:
        return DEFAULT_GATEWAY
    if "://" not in value:
        value = "https://" + value
    if urlparse(value).path in ("", "/"):
        value += "/ipfs"
    return value


def rpc_url() -> str:
    """Ethereum node used to READ the contract (Sepolia)."""
    return os.environ.get("SEPOLIA_RPC_URL", "").strip()


def contract_address() -> str:
    return os.environ.get("CONTRACT_ADDRESS", "").strip()


def chain_id() -> int:
    return int(os.environ.get("CHAIN_ID", "") or 11155111)      # Sepolia


def aes_engine() -> str:
    """'scratch' = our own AES (crypto/gcm.py), 'library' = OpenSSL (crypto/gcm_lib.py). Same file format."""
    value = os.environ.get("AES_ENGINE", "").strip().lower() or "scratch"
    if value not in ("scratch", "library"):
        raise ValueError("AES_ENGINE must be 'scratch' or 'library'")
    return value


def db_settings() -> dict:
    """MySQL/MariaDB connection settings from .env."""
    return {
        "host": os.environ.get("DB_HOST", "127.0.0.1"),
        "port": int(os.environ.get("DB_PORT", "3306")),
        "user": os.environ.get("DB_USER", ""),
        "password": os.environ.get("DB_PASSWORD", ""),
        "database": os.environ.get("DB_NAME", "thesis_dapp"),
    }