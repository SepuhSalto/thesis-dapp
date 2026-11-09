"""Settings read from the .env file in the project root (thesis-dapp/.env)."""

import os
from pathlib import Path

from dotenv import load_dotenv

PROJECT_ROOT = Path(__file__).resolve().parents[2]    # backend/app/config.py -> thesis-dapp
load_dotenv(PROJECT_ROOT / ".env")


def pinata_jwt() -> str:
    return os.environ.get("PINATA_JWT", "")


def ipfs_gateway() -> str:
    """Base URL used to download by CID. Set IPFS_GATEWAY in .env to use your own Pinata gateway."""
    return os.environ.get("IPFS_GATEWAY", "https://ipfs.io/ipfs")


def db_settings() -> dict:
    """MySQL/MariaDB connection settings from .env."""
    return {
        "host": os.environ.get("DB_HOST", "127.0.0.1"),
        "port": int(os.environ.get("DB_PORT", "3306")),
        "user": os.environ.get("DB_USER", ""),
        "password": os.environ.get("DB_PASSWORD", ""),
        "database": os.environ.get("DB_NAME", "thesis_dapp"),
    }