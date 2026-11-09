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