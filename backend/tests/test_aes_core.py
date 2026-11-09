import pytest
from app.crypto.aes import AES256, SBOX, INV_SBOX

# FIPS-197, Appendix C.3 (AES-256)
FIPS_KEY = bytes.fromhex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
FIPS_PT = bytes.fromhex("00112233445566778899aabbccddeeff")
FIPS_CT = bytes.fromhex("8ea2b7ca516745bfeafc49904b496089")

# NIST SP 800-38A, F.1.5 (ECB-AES256), first two blocks
SP_KEY = bytes.fromhex("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4")
SP_VECTORS = [
    ("6bc1bee22e409f96e93d7e117393172a", "f3eed1bdb5d2a03c064b5a7e3db181f8"),
    ("ae2d8a571e03ac9c9eb76fac45af8e51", "591ccb10d410ed26dc5ba74a31362870"),
]


def test_sbox_known_values():
    assert SBOX[0x00] == 0x63
    assert SBOX[0x53] == 0xED
    assert INV_SBOX[0x63] == 0x00


def test_fips197_encrypt():
    assert AES256(FIPS_KEY).encrypt_block(FIPS_PT) == FIPS_CT


def test_fips197_decrypt():
    assert AES256(FIPS_KEY).decrypt_block(FIPS_CT) == FIPS_PT


@pytest.mark.parametrize("pt,ct", SP_VECTORS)
def test_sp800_38a_vectors(pt, ct):
    aes = AES256(SP_KEY)
    assert aes.encrypt_block(bytes.fromhex(pt)) == bytes.fromhex(ct)
    assert aes.decrypt_block(bytes.fromhex(ct)) == bytes.fromhex(pt)


def test_rejects_wrong_key_size():
    with pytest.raises(ValueError):
        AES256(b"short")