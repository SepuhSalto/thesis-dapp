"""
Proof of priority: a commitment that binds the ORIGINAL PDF to the author's wallet.

    commitment = SHA-256( domain || owner wallet (20 bytes) || secret (32 bytes) || SHA-256(PDF) )

Only the commitment goes on the blockchain. It reveals nothing about the PDF because the secret is random.
Later the author shows the PDF and the secret, and anyone can recompute the commitment.

Why the wallet is inside: a thief can copy the commitment from a pending transaction, but for the thief's
own wallet the formula gives a different value, so the copied record proves nothing.
"""

import hashlib
import os

DOMAIN = b"THESIS-PRIORITY-V1"


def new_secret() -> bytes:
    return os.urandom(32)


def commitment(owner_wallet: str, secret: bytes, pdf: bytes) -> bytes:
    wallet = bytes.fromhex(owner_wallet.removeprefix("0x"))
    if len(wallet) != 20 or len(secret) != 32:
        raise ValueError("wallet must be 20 bytes and secret 32 bytes")
    return hashlib.sha256(DOMAIN + wallet + secret + hashlib.sha256(pdf).digest()).digest()
