"""Password hashing and session tokens (standard library only)."""

import hashlib
import hmac
import os

_N, _R, _P = 2 ** 14, 8, 1          # scrypt cost parameters (about 16 MB of memory)


def hash_password(password: str) -> str:
    salt = os.urandom(16)
    digest = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=_N, r=_R, p=_P, dklen=32)
    return f"scrypt${_N}${_R}${_P}${salt.hex()}${digest.hex()}"


def verify_password(password: str, stored: str) -> bool:
    try:
        scheme, n, r, p, salt_hex, digest_hex = stored.split("$")
        if scheme != "scrypt":
            return False
        digest = hashlib.scrypt(password.encode("utf-8"), salt=bytes.fromhex(salt_hex),
                                n=int(n), r=int(r), p=int(p), dklen=32)
        return hmac.compare_digest(digest, bytes.fromhex(digest_hex))
    except (ValueError, TypeError):
        return False


def new_token() -> str:
    """Random session token given to the client."""
    return os.urandom(32).hex()


def token_hash(token: str) -> str:
    """Only the hash of a token is stored in the database."""
    return hashlib.sha256(token.encode("utf-8")).hexdigest()