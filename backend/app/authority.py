"""
The Attribute Authority's keys (CP-ABE public key and master key).

Created once on first start and stored as JSON in backend/authority_keys/ (never committed to git).
The master key can issue a secret key for ANY attribute set, so protect that folder.
To replace the keys:  python -m scripts.rotate_authority
"""

import json
import os
from pathlib import Path
from typing import Tuple

from .crypto import cpabe


def load_or_create(data_dir: Path) -> Tuple[cpabe.PublicKey, cpabe.MasterKey]:
    data_dir.mkdir(parents=True, exist_ok=True)
    pk_file, msk_file = data_dir / "pk.json", data_dir / "msk.json"

    if pk_file.exists() and msk_file.exists():
        pk = cpabe.PublicKey.from_dict(json.loads(pk_file.read_text()))
        msk = cpabe.MasterKey.from_dict(json.loads(msk_file.read_text()))
        return pk, msk

    if pk_file.exists() or msk_file.exists():
        raise RuntimeError(f"only one of pk.json / msk.json is in {data_dir}: restore the other one first")
    pk, msk = cpabe.setup()
    _write_private(msk_file, json.dumps(msk.to_dict()))
    pk_file.write_text(json.dumps(pk.to_dict()))
    return pk, msk


def _write_private(path: Path, text: str) -> None:
    """Create the file readable by its owner only, from the first byte."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(text)