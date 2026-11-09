"""
CP-ABE: Ciphertext-Policy Attribute-Based Encryption.

Scheme: Bethencourt-Sahai-Waters (2007) with an access tree, adapted to an
ASYMMETRIC pairing e: G1 x G2 -> GT (BLS12-381).

    Setup      alpha, beta random in Zp
               PK  = ( h = g1^beta ,  egg = e(g1,g2)^alpha )
               MSK = ( beta ,  g_alpha = g2^alpha )

    KeyGen     for attribute set S, pick r; for each j in S pick r_j
               D    = g2^((alpha + r) / beta)                    in G2
               D_j  = g2^r * H(j)^r_j                            in G2
               D'_j = g1^r_j                                     in G1

    Encrypt    message M in GT, access tree T, pick s
               C~ = M * egg^s ,  C = h^s                         (C in G1)
               share s down the tree with polynomials, q_root(0) = s
               for each leaf y:  C_y = g1^q_y(0)                 in G1
                                 C'_y = H(att(y))^q_y(0)         in G2

    Decrypt    leaf:  F_y = e(C_y, D_j) / e(D'_j, C'_y) = e(g1,g2)^(r q_y(0))
               gate:  combine children with Lagrange interpolation at 0
               root:  A = e(g1,g2)^(r s)
               M = C~ / ( e(C, D) / A )

H maps an attribute string to a point in G2 (hash-to-curve).
Each KeyGen uses a fresh r, so two users cannot pool keys (collusion resistance).
"""

from dataclasses import dataclass
from typing import Dict, List, Tuple

from . import pairing as P
from .policy import Gate, Leaf, Node, leaves, parse_policy, satisfies


class PolicyNotSatisfied(Exception):
    """The key's attributes do not satisfy the ciphertext's access policy."""


# ------------------------------------------------------------------- key types
@dataclass
class PublicKey:
    h: object      # G1
    egg: object    # GT

    def to_dict(self) -> dict:
        return {"h": P.g1_to_bytes(self.h).hex(), "egg": P.gt_to_bytes(self.egg).hex()}

    @classmethod
    def from_dict(cls, d: dict) -> "PublicKey":
        return cls(P.g1_from_bytes(bytes.fromhex(d["h"])), P.gt_from_bytes(bytes.fromhex(d["egg"])))


@dataclass
class MasterKey:
    beta: int
    g_alpha: object   # G2

    def to_dict(self) -> dict:
        return {"beta": self.beta.to_bytes(32, "big").hex(),
                "g_alpha": P.g2_to_bytes(self.g_alpha).hex()}

    @classmethod
    def from_dict(cls, d: dict) -> "MasterKey":
        return cls(int.from_bytes(bytes.fromhex(d["beta"]), "big"),
                   P.g2_from_bytes(bytes.fromhex(d["g_alpha"])))


@dataclass
class SecretKey:
    attributes: List[str]
    d: object                                   # G2
    components: Dict[str, Tuple[object, object]]  # attr -> (D_j in G2, D'_j in G1)

    def to_dict(self) -> dict:
        return {
            "attributes": list(self.attributes),
            "d": P.g2_to_bytes(self.d).hex(),
            "components": {
                a: [P.g2_to_bytes(dj).hex(), P.g1_to_bytes(dpj).hex()]
                for a, (dj, dpj) in self.components.items()
            },
        }

    @classmethod
    def from_dict(cls, d: dict) -> "SecretKey":
        return cls(
            list(d["attributes"]),
            P.g2_from_bytes(bytes.fromhex(d["d"])),
            {a: (P.g2_from_bytes(bytes.fromhex(v[0])), P.g1_from_bytes(bytes.fromhex(v[1])))
             for a, v in d["components"].items()},
        )


@dataclass
class Ciphertext:
    policy: str
    c_tilde: object                       # GT
    c: object                             # G1
    leaf_parts: List[Tuple[object, object]]   # per leaf, DFS order: (C_y in G1, C'_y in G2)

    def to_bytes(self) -> bytes:
        """Binary form WITHOUT the policy text (the policy is stored beside it)."""
        out = [P.gt_to_bytes(self.c_tilde), P.g1_to_bytes(self.c)]
        for c_y, c_py in self.leaf_parts:
            out.append(P.g1_to_bytes(c_y))
            out.append(P.g2_to_bytes(c_py))
        return b"".join(out)

    @classmethod
    def from_bytes(cls, policy: str, data: bytes) -> "Ciphertext":
        n = len(leaves(parse_policy(policy)))
        if len(data) != ciphertext_size(n):
            raise ValueError("ciphertext has the wrong length for this policy")
        c_tilde = P.gt_from_bytes(data[:576])
        c = P.g1_from_bytes(data[576:624])
        parts, pos = [], 624
        for _ in range(n):
            c_y = P.g1_from_bytes(data[pos:pos + 48])
            c_py = P.g2_from_bytes(data[pos + 48:pos + 144])
            parts.append((c_y, c_py))
            pos += 144
        return cls(policy, c_tilde, c, parts)


def ciphertext_size(n_leaves: int) -> int:
    """Size in bytes of Ciphertext.to_bytes() for a policy with n leaves."""
    return 576 + 48 + 144 * n_leaves


# ----------------------------------------------------------------------- setup
def setup() -> Tuple[PublicKey, MasterKey]:
    alpha = P.rand_scalar()
    beta = P.rand_scalar()
    pk = PublicKey(
        h=P.g1_mul(P.GEN1, beta),
        egg=P.gt_pow(P.pair(P.GEN1, P.GEN2), alpha),
    )
    msk = MasterKey(beta=beta, g_alpha=P.g2_mul(P.GEN2, alpha))
    return pk, msk


# ---------------------------------------------------------------------- keygen
def keygen(msk: MasterKey, attributes: List[str]) -> SecretKey:
    attributes = list(dict.fromkeys(attributes))      # unique, keep order
    r = P.rand_scalar()
    g2_r = P.g2_mul(P.GEN2, r)
    d = P.g2_mul(P.g2_add(msk.g_alpha, g2_r), P.inv_mod(msk.beta))

    components = {}
    for attr in attributes:
        r_j = P.rand_scalar()
        d_j = P.g2_add(g2_r, P.g2_mul(P.hash_to_g2(attr), r_j))
        d_pj = P.g1_mul(P.GEN1, r_j)
        components[attr] = (d_j, d_pj)
    return SecretKey(attributes, d, components)


# --------------------------------------------------------------------- encrypt
def _poly_eval(coeffs: List[int], x: int) -> int:
    result = 0
    for c in reversed(coeffs):                         # Horner's rule
        result = (result * x + c) % P.ORDER
    return result


def _share_secret(node: Node, secret: int, out: List[int]) -> None:
    """Split `secret` down the tree; append each leaf's share (DFS order)."""
    if isinstance(node, Leaf):
        out.append(secret)
        return
    k = node.threshold
    coeffs = [secret] + [P.rand_scalar() for _ in range(k - 1)]   # degree k-1 polynomial
    for index, child in enumerate(node.children, start=1):
        _share_secret(child, _poly_eval(coeffs, index), out)


def encrypt(pk: PublicKey, message, policy: str) -> Ciphertext:
    """Encrypt a GT element `message` under the access policy."""
    tree = parse_policy(policy)
    s = P.rand_scalar()

    shares: List[int] = []
    _share_secret(tree, s, shares)

    parts = []
    for leaf, share in zip(leaves(tree), shares):
        c_y = P.g1_mul(P.GEN1, share)
        c_py = P.g2_mul(P.hash_to_g2(leaf.attribute), share)
        parts.append((c_y, c_py))

    return Ciphertext(
        policy=policy,
        c_tilde=P.gt_mul(message, P.gt_pow(pk.egg, s)),
        c=P.g1_mul(pk.h, s),
        leaf_parts=parts,
    )


# --------------------------------------------------------------------- decrypt
def _lagrange_at_zero(i: int, indices: List[int]) -> int:
    """Lagrange coefficient for index i, evaluated at x = 0, over Zp."""
    num, den = 1, 1
    for j in indices:
        if j != i:
            num = (num * (-j)) % P.ORDER
            den = (den * (i - j)) % P.ORDER
    return (num * P.inv_mod(den)) % P.ORDER


def _decrypt_node(node, sk, ct, attrs, leaf_pos):
    if isinstance(node, Leaf):
        c_y, c_py = ct.leaf_parts[leaf_pos[id(node)]]
        d_j, d_pj = sk.components[node.attribute]
        # e(C_y, D_j) / e(D'_j, C'_y)  =  e(g1,g2)^(r * q_y(0))
        return P.gt_div(P.pair(c_y, d_j), P.pair(d_pj, c_py))

    chosen = [(i, ch) for i, ch in enumerate(node.children, start=1)
              if satisfies(ch, attrs)][:node.threshold]
    indices = [i for i, _ in chosen]
    result = P.gt_one()
    for i, child in chosen:
        f = _decrypt_node(child, sk, ct, attrs, leaf_pos)
        result = P.gt_mul(result, P.gt_pow(f, _lagrange_at_zero(i, indices)))
    return result


def decrypt(sk: SecretKey, ct: Ciphertext):
    """Recover the GT message, or raise PolicyNotSatisfied."""
    tree = parse_policy(ct.policy)
    attrs = set(sk.attributes)
    if not satisfies(tree, attrs):
        raise PolicyNotSatisfied("attributes do not satisfy the policy")

    leaf_pos = {id(leaf): i for i, leaf in enumerate(leaves(tree))}
    a = _decrypt_node(tree, sk, ct, attrs, leaf_pos)          # e(g1,g2)^(r s)
    blinding = P.gt_div(P.pair(ct.c, sk.d), a)                # e(g1,g2)^(alpha s)
    return P.gt_div(ct.c_tilde, blinding)


# ----------------------------------------------------------------- convenience
def random_message():
    """A uniformly random element of GT (used as the KEM secret)."""
    return P.gt_pow(P.pair(P.GEN1, P.GEN2), P.rand_scalar())