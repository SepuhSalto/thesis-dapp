import os
import pytest
from app.crypto.gcm import gcm_encrypt, gcm_decrypt, InvalidTag, generate_key, generate_iv

H = bytes.fromhex

# NIST/McGrew-Viega GCM spec test cases for AES-256
ZERO_KEY = bytes(32)
ZERO_IV = bytes(12)
KEY = H("feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308")
IV = H("cafebabefacedbaddecaf888")
PT = H(
    "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72"
    "1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39"
)
AAD = H("feedfacedeadbeeffeedfacedeadbeefabaddad2")


def test_case_13_empty():
    out = gcm_encrypt(ZERO_KEY, ZERO_IV, b"")
    assert out == H("530f8afbc74536b9a963b4f1c4cb738b")


def test_case_14_one_zero_block():
    out = gcm_encrypt(ZERO_KEY, ZERO_IV, bytes(16))
    assert out[:16] == H("cea7403d4d606b6e074ec5d3baf39d18")
    assert out[16:] == H("d0d1c8a799996bf0265b98b5d48ab919")


def test_case_16_with_aad():
    out = gcm_encrypt(KEY, IV, PT, AAD)
    assert out[:-16] == H(
        "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa"
        "8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662"
    )
    assert out[-16:] == H("76fc6ece0f4e1768cddf8853bb2d551b")


@pytest.mark.parametrize("size", [0, 1, 15, 16, 17, 31, 32, 100, 4096])
def test_roundtrip_various_sizes(size):
    key, iv = generate_key(), generate_iv()
    data = os.urandom(size)
    assert gcm_decrypt(key, iv, gcm_encrypt(key, iv, data)) == data


def test_flipped_ciphertext_byte_is_rejected():
    key, iv = generate_key(), generate_iv()
    blob = bytearray(gcm_encrypt(key, iv, b"secret manuscript" * 10))
    blob[5] ^= 0x01
    with pytest.raises(InvalidTag):
        gcm_decrypt(key, iv, bytes(blob))


def test_flipped_tag_byte_is_rejected():
    key, iv = generate_key(), generate_iv()
    blob = bytearray(gcm_encrypt(key, iv, b"secret manuscript"))
    blob[-1] ^= 0x80
    with pytest.raises(InvalidTag):
        gcm_decrypt(key, iv, bytes(blob))


def test_wrong_key_is_rejected():
    iv = generate_iv()
    blob = gcm_encrypt(generate_key(), iv, b"secret")
    with pytest.raises(InvalidTag):
        gcm_decrypt(generate_key(), iv, blob)


def test_wrong_aad_is_rejected():
    key, iv = generate_key(), generate_iv()
    blob = gcm_encrypt(key, iv, b"secret", b"journal=JIKI")
    with pytest.raises(InvalidTag):
        gcm_decrypt(key, iv, blob, b"journal=OTHER")