"""
AES-256 block cipher, implemented from scratch following FIPS-197.

This file only does ONE thing: encrypt/decrypt a single 16-byte block with a
32-byte key. Modes of operation (CTR / GCM) live in gcm.py.

State layout: a block is 16 bytes, read column by column (FIPS-197 sec 3.4):
    byte index  =  row + 4 * column
"""

# ---------------------------------------------------------------- GF(2^8) math
# AES works in the finite field GF(2^8) with the polynomial x^8+x^4+x^3+x+1.

_POLY = 0x11B


def _xtime(a: int) -> int:
    """Multiply by x (i.e. by 2) in GF(2^8)."""
    a <<= 1
    if a & 0x100:
        a ^= _POLY
    return a & 0xFF


def _gmul(a: int, b: int) -> int:
    """Multiply two bytes in GF(2^8)."""
    result = 0
    while b:
        if b & 1:
            result ^= a
        a = _xtime(a)
        b >>= 1
    return result


# -------------------------------------------------------------------- S-boxes
def _build_sboxes():
    """Build the S-box: multiplicative inverse in GF(2^8), then affine map."""
    inverse = [0] * 256
    for x in range(1, 256):
        for y in range(1, 256):
            if _gmul(x, y) == 1:
                inverse[x] = y
                break

    sbox = [0] * 256
    for x in range(256):
        b = inverse[x]
        s = b
        for shift in range(1, 5):
            s ^= ((b << shift) | (b >> (8 - shift))) & 0xFF  # rotate left
        sbox[x] = s ^ 0x63

    inv_sbox = [0] * 256
    for x in range(256):
        inv_sbox[sbox[x]] = x
    return sbox, inv_sbox


SBOX, INV_SBOX = _build_sboxes()

# Round constants for the key schedule (powers of x in GF(2^8)).
_RCON = [0x00]
for _ in range(1, 15):
    _RCON.append(_xtime(_RCON[-1]) if _RCON[-1] else 0x01)

# Precomputed multiplication tables used by MixColumns.
_MUL2 = [_gmul(x, 2) for x in range(256)]
_MUL3 = [_gmul(x, 3) for x in range(256)]
_MUL9 = [_gmul(x, 9) for x in range(256)]
_MUL11 = [_gmul(x, 11) for x in range(256)]
_MUL13 = [_gmul(x, 13) for x in range(256)]
_MUL14 = [_gmul(x, 14) for x in range(256)]


# --------------------------------------------------------------- round steps
def _sub_bytes(state):
    for i in range(16):
        state[i] = SBOX[state[i]]


def _inv_sub_bytes(state):
    for i in range(16):
        state[i] = INV_SBOX[state[i]]


def _shift_rows(state):
    # row r is rotated left by r positions
    old = state[:]
    for r in range(4):
        for c in range(4):
            state[r + 4 * c] = old[r + 4 * ((c + r) % 4)]


def _inv_shift_rows(state):
    old = state[:]
    for r in range(4):
        for c in range(4):
            state[r + 4 * ((c + r) % 4)] = old[r + 4 * c]


def _mix_columns(state):
    for c in range(4):
        a0, a1, a2, a3 = state[4 * c: 4 * c + 4]
        state[4 * c + 0] = _MUL2[a0] ^ _MUL3[a1] ^ a2 ^ a3
        state[4 * c + 1] = a0 ^ _MUL2[a1] ^ _MUL3[a2] ^ a3
        state[4 * c + 2] = a0 ^ a1 ^ _MUL2[a2] ^ _MUL3[a3]
        state[4 * c + 3] = _MUL3[a0] ^ a1 ^ a2 ^ _MUL2[a3]


def _inv_mix_columns(state):
    for c in range(4):
        a0, a1, a2, a3 = state[4 * c: 4 * c + 4]
        state[4 * c + 0] = _MUL14[a0] ^ _MUL11[a1] ^ _MUL13[a2] ^ _MUL9[a3]
        state[4 * c + 1] = _MUL9[a0] ^ _MUL14[a1] ^ _MUL11[a2] ^ _MUL13[a3]
        state[4 * c + 2] = _MUL13[a0] ^ _MUL9[a1] ^ _MUL14[a2] ^ _MUL11[a3]
        state[4 * c + 3] = _MUL11[a0] ^ _MUL13[a1] ^ _MUL9[a2] ^ _MUL14[a3]


def _add_round_key(state, round_key):
    for i in range(16):
        state[i] ^= round_key[i]


# ------------------------------------------------------------- key schedule
_NK = 8    # key length in 32-bit words (256 bits)
_NR = 14   # number of rounds


def _expand_key(key: bytes):
    """Return 15 round keys, each a list of 16 bytes."""
    words = [list(key[4 * i: 4 * i + 4]) for i in range(_NK)]
    for i in range(_NK, 4 * (_NR + 1)):
        temp = words[i - 1][:]
        if i % _NK == 0:
            temp = temp[1:] + temp[:1]                 # RotWord
            temp = [SBOX[b] for b in temp]             # SubWord
            temp[0] ^= _RCON[i // _NK]
        elif i % _NK == 4:
            temp = [SBOX[b] for b in temp]             # SubWord only
        words.append([words[i - _NK][j] ^ temp[j] for j in range(4)])

    round_keys = []
    for r in range(_NR + 1):
        rk = []
        for w in words[4 * r: 4 * r + 4]:
            rk.extend(w)
        round_keys.append(rk)
    return round_keys


# ---------------------------------------------------------------- the cipher
class AES256:
    BLOCK_SIZE = 16
    KEY_SIZE = 32

    def __init__(self, key: bytes):
        if len(key) != self.KEY_SIZE:
            raise ValueError("AES-256 needs a 32-byte key")
        self._round_keys = _expand_key(bytes(key))

    def encrypt_block(self, block: bytes) -> bytes:
        if len(block) != 16:
            raise ValueError("block must be 16 bytes")
        state = list(block)
        _add_round_key(state, self._round_keys[0])
        for rnd in range(1, _NR):
            _sub_bytes(state)
            _shift_rows(state)
            _mix_columns(state)
            _add_round_key(state, self._round_keys[rnd])
        _sub_bytes(state)
        _shift_rows(state)
        _add_round_key(state, self._round_keys[_NR])
        return bytes(state)

    def decrypt_block(self, block: bytes) -> bytes:
        if len(block) != 16:
            raise ValueError("block must be 16 bytes")
        state = list(block)
        _add_round_key(state, self._round_keys[_NR])
        for rnd in range(_NR - 1, 0, -1):
            _inv_shift_rows(state)
            _inv_sub_bytes(state)
            _add_round_key(state, self._round_keys[rnd])
            _inv_mix_columns(state)
        _inv_shift_rows(state)
        _inv_sub_bytes(state)
        _add_round_key(state, self._round_keys[0])
        return bytes(state)