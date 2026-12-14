"""Check a proof-of-priority receipt against the blockchain. Needs no account on our server.

Run from the backend folder:   python -m scripts.verify_receipt receipt.json original.pdf
"""

import json
import sys
from datetime import datetime, timezone
from pathlib import Path

from app import config, priority
from app.chain import RegistryClient


def verify(receipt: dict, pdf: bytes, chain):
    """-> (ok, message)"""
    owner = receipt["owner_wallet"]
    expected = "0x" + priority.commitment(owner, bytes.fromhex(receipt["secret"]), pdf).hex()
    record = chain.get_manuscript(receipt["cid"], owner)
    if record is None:
        return False, "this wallet has no record of this CID on the blockchain"
    if record.commitment != expected:
        return False, "this PDF, secret and wallet do NOT match the commitment on the blockchain"
    when = datetime.fromtimestamp(record.timestamp, timezone.utc)
    return True, f"wallet {owner} held exactly this PDF no later than {when:%Y-%m-%d %H:%M:%S} UTC"


def main():
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    receipt, pdf = json.loads(Path(sys.argv[1]).read_text()), Path(sys.argv[2]).read_bytes()
    chain = RegistryClient(config.rpc_url(), config.contract_address(), config.chain_id())
    if receipt["contract"].lower() != chain.contract or receipt["chain_id"] != chain.chain_id:
        sys.exit("This receipt is for a different contract or network than CONTRACT_ADDRESS in .env.")
    ok, message = verify(receipt, pdf, chain)
    print(("PROVEN: " if ok else "NOT PROVEN: ") + message)
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
