"""
Hybrid cryptography: AES-256-GCM for the document, CP-ABE for the AES key.

ENCRYPT (researcher uploads a manuscript)
    1. random AES-256 key + random 12-byte IV
    2. enc_doc = AES-GCM(key, iv, pdf)          (policy is bound in as extra data)
    3. pick a random GT element M, CP-ABE-encrypt M under the policy   (the KEM)
    4. mask = SHA-256(M);   wrapped_key = aes_key XOR mask
    5. enc_key = CP-ABE ciphertext || wrapped_key
    6. package = JSON { enc_doc, enc_key, policy, iv }      (Table 7.1)
    7. doc_hash = SHA-256(package bytes)   <- this is what goes on the blockchain

DECRYPT (reviewer opens a manuscript)
    CP-ABE-decrypt M with the reviewer's secret key (fails if attributes don't
    match) -> mask -> aes_key -> AES-GCM-decrypt the document (fails if modified).

Nothing here is written to disk: keys and plaintext only live in local variables.
"""

import base64
import hashlib
import json
from dataclasses import dataclass

from . import cpabe, gcm, gcm_lib
from . import pairing as P
from .gcm import InvalidTag, generate_iv, generate_key

__all__ = [
    "EncryptedPackage", "PackageFormatError", "InvalidTag",
    "encrypt_document", "decrypt_document", "doc_hash", "verify_hash",
]

_KEM_DOMAIN = b"THESIS-CPABE-KEM-V1"
_WRAPPED_KEY_SIZE = 32
_ENGINES = {"scratch": gcm, "library": gcm_lib}      # same format, so they are interchangeable


class PackageFormatError(ValueError):
    """The package is not valid JSON or is missing/garbled fields."""


@dataclass
class EncryptedPackage:
    data: bytes        # exact bytes to upload to IPFS
    doc_hash: bytes    # SHA-256 of `data` (32 bytes) - anchor this on-chain

    @property
    def doc_hash_hex(self) -> str:
        return "0x" + self.doc_hash.hex()


def _mask_from_gt(message) -> bytes:
    """Derive a 32-byte mask from a GT element (key derivation)."""
    return hashlib.sha256(_KEM_DOMAIN + P.gt_to_bytes(message)).digest()


def _xor(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _unb64(text: str) -> bytes:
    return base64.b64decode(text.encode("ascii"), validate=True)


def doc_hash(package_bytes: bytes) -> bytes:
    """SHA-256 of the exact package bytes."""
    return hashlib.sha256(package_bytes).digest()


def verify_hash(package_bytes: bytes, expected: bytes) -> bool:
    """Does the package still match the hash that was recorded on-chain?"""
    return doc_hash(package_bytes) == expected


def encrypt_document(pk: cpabe.PublicKey, plaintext: bytes, policy: str, engine: str = "scratch") -> EncryptedPackage:
    aes_key = generate_key()
    iv = generate_iv()
    enc_doc = _ENGINES[engine].gcm_encrypt(aes_key, iv, plaintext, aad=policy.encode("utf-8"))

    kem_message = cpabe.random_message()
    abe_ct = cpabe.encrypt(pk, kem_message, policy)
    wrapped_key = _xor(aes_key, _mask_from_gt(kem_message))
    enc_key = abe_ct.to_bytes() + wrapped_key

    package = {
        "enc_doc": _b64(enc_doc),
        "enc_key": _b64(enc_key),
        "policy": policy,
        "iv": _b64(iv),
    }
    data = json.dumps(package, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return EncryptedPackage(data=data, doc_hash=doc_hash(data))


def decrypt_document(sk: cpabe.SecretKey, package_bytes: bytes, engine: str = "scratch") -> bytes:
    try:
        package = json.loads(package_bytes.decode("utf-8"))
        enc_doc = _unb64(package["enc_doc"])
        enc_key = _unb64(package["enc_key"])
        policy = package["policy"]
        iv = _unb64(package["iv"])
        if not isinstance(policy, str) or len(enc_key) <= _WRAPPED_KEY_SIZE:
            raise ValueError("bad fields")
        abe_ct = cpabe.Ciphertext.from_bytes(policy, enc_key[:-_WRAPPED_KEY_SIZE])
    except (KeyError, ValueError, UnicodeDecodeError) as exc:
        raise PackageFormatError(f"invalid package: {exc}") from exc

    kem_message = cpabe.decrypt(sk, abe_ct)            # may raise PolicyNotSatisfied
    aes_key = _xor(enc_key[-_WRAPPED_KEY_SIZE:], _mask_from_gt(kem_message))
    return _ENGINES[engine].gcm_decrypt(aes_key, iv, enc_doc, aad=policy.encode("utf-8"))   # may raise InvalidTag