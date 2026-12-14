"""
AES-256-GCM from the `cryptography` library (OpenSSL, uses the CPU's AES instructions).

Same inputs and outputs as our own gcm.py, so either one can open what the other one wrote. Used for the
speed comparison, and by the app when AES_ENGINE=library is set in .env.
"""

from cryptography.exceptions import InvalidTag as _LibInvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .gcm import TAG_SIZE, InvalidTag, _check


def gcm_encrypt(key: bytes, iv: bytes, plaintext: bytes, aad: bytes = b"") -> bytes:
    _check(key, iv)
    return AESGCM(key).encrypt(iv, plaintext, aad)


def gcm_decrypt(key: bytes, iv: bytes, data: bytes, aad: bytes = b"") -> bytes:
    _check(key, iv)
    if len(data) < TAG_SIZE:
        raise InvalidTag("data too short")
    try:
        return AESGCM(key).decrypt(iv, data, aad)
    except _LibInvalidTag:
        raise InvalidTag("authentication failed") from None
