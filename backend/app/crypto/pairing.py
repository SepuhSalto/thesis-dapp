"""
Thin math layer over py_ecc for the BLS12-381 pairing groups.

This is the ONLY file that touches py_ecc. cpabe.py uses these helpers, so the
pairing library can be swapped by changing just this file.

Groups (all of prime order ORDER):
    G1  - points on E(Fp)         (48 bytes compressed)
    G2  - points on E'(Fp2)       (96 bytes compressed)
    GT  - elements of Fp12        (576 bytes, 12 coefficients x 48 bytes)

Pairing:  pair(P in G1, Q in G2) -> element of GT   (bilinear, non-degenerate)
"""

import hashlib
import os

from py_ecc.bls.hash_to_curve import hash_to_G2
from py_ecc.bls.point_compression import (
    compress_G1,
    compress_G2,
    decompress_G1,
    decompress_G2,
)
from py_ecc.optimized_bls12_381 import (
    FQ12,
    G1,
    G2,
    add,
    curve_order,
    multiply,
    neg,
    pairing,
)

ORDER = curve_order          # size of the scalar field Zp (255 bits)
GEN1 = G1                    # generator of G1
GEN2 = G2                    # generator of G2

_HASH_DST = b"THESIS-CPABE-ATTRIBUTE-HASH-V1"


# ---------------------------------------------------------------- scalars (Zp)
def rand_scalar() -> int:
    """Uniform random scalar in [1, ORDER-1]. 384 random bits -> negligible bias."""
    return int.from_bytes(os.urandom(48), "big") % (ORDER - 1) + 1


def inv_mod(x: int) -> int:
    """Modular inverse in Zp."""
    return pow(x, -1, ORDER)


# --------------------------------------------------------------------- G1 / G2
def g1_mul(point, k: int):
    return multiply(point, k % ORDER)


def g2_mul(point, k: int):
    return multiply(point, k % ORDER)


def g1_add(a, b):
    return add(a, b)


def g2_add(a, b):
    return add(a, b)


def g2_neg(a):
    return neg(a)


def hash_to_g2(attribute: str):
    """Map an attribute string (e.g. 'Role=Reviewer') to a point in G2."""
    return hash_to_G2(attribute.encode("utf-8"), _HASH_DST, hashlib.sha256)


# ------------------------------------------------------------------------- GT
def pair(p1, q2):
    """Bilinear pairing e(P, Q), P in G1, Q in G2, result in GT."""
    return pairing(q2, p1)   # py_ecc takes the G2 point first


def gt_mul(a, b):
    return a * b


def gt_div(a, b):
    return a / b


def gt_pow(a, k: int):
    return a ** (k % ORDER)


def gt_one():
    return FQ12.one()


# ---------------------------------------------------------------- serialization
def g1_to_bytes(point) -> bytes:
    return compress_G1(point).to_bytes(48, "big")


def g1_from_bytes(data: bytes):
    return decompress_G1(int.from_bytes(data, "big"))


def g2_to_bytes(point) -> bytes:
    z1, z2 = compress_G2(point)
    return z1.to_bytes(48, "big") + z2.to_bytes(48, "big")


def g2_from_bytes(data: bytes):
    return decompress_G2((int.from_bytes(data[:48], "big"), int.from_bytes(data[48:], "big")))


def gt_to_bytes(element) -> bytes:
    return b"".join(int(c).to_bytes(48, "big") for c in element.coeffs)


def gt_from_bytes(data: bytes):
    coeffs = [int.from_bytes(data[i:i + 48], "big") for i in range(0, 576, 48)]
    return FQ12(coeffs)