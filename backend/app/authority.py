"""
The Attribute Authority's keys (CP-ABE public key and master key).

Created once on first start and stored as JSON in the data directory.
The master key can issue a secret key for ANY attribute set, so protect data/.
"""

import json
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

    pk, msk = cpabe.setup()
    pk_file.write_text(json.dumps(pk.to_dict()))
    msk_file.write_text(json.dumps(msk.to_dict()))
    msk_file.chmod(0o600)
    return pk, msk