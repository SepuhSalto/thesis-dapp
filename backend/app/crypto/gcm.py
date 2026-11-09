"""
AES-256-GCM (NIST SP 800-38D), built on our own block cipher in aes.py.

GCM = CTR mode (confidentiality) + GHASH (authentication tag).

Public API
----------
    generate_key()                       -> 32 random bytes
    generate_iv()                        -> 12 random bytes
    gcm_encrypt(key, iv, plaintext, aad) -> ciphertext || 16-byte tag
    gcm_decrypt(key, iv, data, aad)      -> plaintext (raises InvalidTag)

Only 96-bit (12-byte) IVs are supported, which is the standard choice.
Never reuse an (key, iv) pair.
"""

import os

from .aes import AES256

TAG_SIZE = 16
IV_SIZE = 12


class InvalidTag(Exception):
    """Authentication failed: wrong key, wrong IV, or modified data."""


def generate_key() -> bytes:
    return os.urandom(32)


def generate_iv() -> bytes:
    return os.urandom(IV_SIZE)


# ------------------------------------------------- GF(2^128) arithmetic (GHASH)
_R = 0xE1 << 120  # reduction constant for x^128 + x^7 + x^2 + x + 1 (bit-reflected)


def _gf_mult(x: int, y: int) -> int:
    """Slow reference multiplication in GF(2^128) (SP 800-38D, Algorithm 1)."""
    z = 0
    v = y
    for i in range(127, -1, -1):
        if (x >> i) & 1:
            z ^= v
        v = (v >> 1) ^ _R if v & 1 else v >> 1
    return z


class _GHash:
    """
    Fast multiplication by the fixed hash key H.

    Multiplying by H is linear over GF(2): H*(a XOR b) = H*a XOR H*b.
    So we precompute, for each of the 16 byte positions and each of the 256
    byte values, the product with H. Multiplying a block then costs just
    16 table lookups and XORs.
    """

    def __init__(self, h: int):
        # products of H with each single bit
        basis = [_gf_mult(1 << i, h) for i in range(128)]
        self._tables = []
        for pos in range(16):                      # pos 0 = most significant byte
            shift = 8 * (15 - pos)
            table = [0] * 256
            for value in range(1, 256):
                low = value & -value               # lowest set bit
                table[value] = table[value ^ low] ^ basis[shift + low.bit_length() - 1]
            self._tables.append(table)

    def mul_h(self, x: int) -> int:
        t = self._tables
        b = x.to_bytes(16, "big")
        return (
            t[0][b[0]] ^ t[1][b[1]] ^ t[2][b[2]] ^ t[3][b[3]]
            ^ t[4][b[4]] ^ t[5][b[5]] ^ t[6][b[6]] ^ t[7][b[7]]
            ^ t[8][b[8]] ^ t[9][b[9]] ^ t[10][b[10]] ^ t[11][b[11]]
            ^ t[12][b[12]] ^ t[13][b[13]] ^ t[14][b[14]] ^ t[15][b[15]]
        )

    def ghash(self, aad: bytes, ciphertext: bytes) -> int:
        y = 0
        for data in (aad, ciphertext):
            full = len(data) - (len(data) % 16)
            for i in range(0, full, 16):
                y = self.mul_h(y ^ int.from_bytes(data[i:i + 16], "big"))
            if full < len(data):                    # last partial block, zero-padded
                tail = data[full:] + b"\x00" * (16 - (len(data) - full))
                y = self.mul_h(y ^ int.from_bytes(tail, "big"))
        lengths = ((len(aad) * 8) << 64) | (len(ciphertext) * 8)
        return self.mul_h(y ^ lengths)


# ------------------------------------------------------------------ CTR mode
def _ctr_xor(aes: AES256, iv: bytes, data: bytes) -> bytes:
    """XOR data with the AES-CTR keystream. Counter starts at 2 (J0 + 1)."""
    if not data:
        return b""
    n_blocks = (len(data) + 15) // 16
    encrypt_block = aes.encrypt_block
    stream = bytearray()
    for i in range(n_blocks):
        counter_block = iv + ((i + 2) & 0xFFFFFFFF).to_bytes(4, "big")
        stream += encrypt_block(counter_block)
    n = len(data)
    return (int.from_bytes(data, "big") ^ int.from_bytes(stream[:n], "big")).to_bytes(n, "big")


def _check(key: bytes, iv: bytes):
    if len(key) != 32:
        raise ValueError("key must be 32 bytes")
    if len(iv) != IV_SIZE:
        raise ValueError("iv must be 12 bytes")


def _tag(aes: AES256, ghash: _GHash, iv: bytes, aad: bytes, ciphertext: bytes) -> bytes:
    j0 = iv + b"\x00\x00\x00\x01"
    s = ghash.ghash(aad, ciphertext)
    mask = int.from_bytes(aes.encrypt_block(j0), "big")
    return (s ^ mask).to_bytes(16, "big")


def _constant_time_equal(a: bytes, b: bytes) -> bool:
    if len(a) != len(b):
        return False
    diff = 0
    for x, y in zip(a, b):
        diff |= x ^ y
    return diff == 0


# ----------------------------------------------------------------- public API
def gcm_encrypt(key: bytes, iv: bytes, plaintext: bytes, aad: bytes = b"") -> bytes:
    _check(key, iv)
    aes = AES256(key)
    ghash = _GHash(int.from_bytes(aes.encrypt_block(bytes(16)), "big"))
    ciphertext = _ctr_xor(aes, iv, plaintext)
    return ciphertext + _tag(aes, ghash, iv, aad, ciphertext)


def gcm_decrypt(key: bytes, iv: bytes, data: bytes, aad: bytes = b"") -> bytes:
    _check(key, iv)
    if len(data) < TAG_SIZE:
        raise InvalidTag("data too short")
    ciphertext, tag = data[:-TAG_SIZE], data[-TAG_SIZE:]
    aes = AES256(key)
    ghash = _GHash(int.from_bytes(aes.encrypt_block(bytes(16)), "big"))
    if not _constant_time_equal(tag, _tag(aes, ghash, iv, aad, ciphertext)):
        raise InvalidTag("authentication failed")
    return _ctr_xor(aes, iv, ciphertext)