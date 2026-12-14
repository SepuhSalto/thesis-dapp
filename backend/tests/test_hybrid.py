import base64
import json
import os

import pytest

from app.crypto import cpabe
from app.crypto.cpabe import PolicyNotSatisfied
from app.crypto.hybrid import (
    InvalidTag, PackageFormatError, decrypt_document, doc_hash, encrypt_document, verify_hash,
)

POLICY = "Role=Reviewer AND JournalID=JIKI"
PDF = b"%PDF-1.7\n" + os.urandom(50_000) + b"\n%%EOF"


@pytest.fixture(scope="module")
def system():
    pk, msk = cpabe.setup()
    reviewer = cpabe.keygen(msk, ["Role=Reviewer", "JournalID=JIKI"])
    return pk, msk, reviewer


@pytest.fixture(scope="module")
def package(system):
    pk, _, _ = system
    return encrypt_document(pk, PDF, POLICY)


def test_authorized_reviewer_recovers_pdf(system, package):
    _, _, reviewer = system
    assert decrypt_document(reviewer, package.data) == PDF


def test_package_has_the_fields_of_table_7_1(package):
    fields = json.loads(package.data)
    assert set(fields) == {"enc_doc", "enc_key", "policy", "iv"}
    assert fields["policy"] == POLICY


def test_plaintext_is_not_visible_in_package(package):
    assert PDF[:200] not in package.data
    assert b"%PDF" not in package.data


@pytest.mark.parametrize("attrs", [
    ["Role=Reviewer", "JournalID=JTECH"],
    ["Role=Researcher", "JournalID=JIKI"],
    [],
])
def test_wrong_attributes_cannot_decrypt(system, package, attrs):
    _, msk, _ = system
    with pytest.raises(PolicyNotSatisfied):
        decrypt_document(cpabe.keygen(msk, attrs), package.data)


def test_hash_matches_untouched_package(package):
    assert verify_hash(package.data, package.doc_hash)
    assert package.doc_hash_hex.startswith("0x") and len(package.doc_hash_hex) == 66


def test_hash_detects_one_byte_change(package):
    tampered = bytearray(package.data)
    tampered[len(tampered) // 2] ^= 0x01
    assert not verify_hash(bytes(tampered), package.doc_hash)


def test_hash_detects_appended_data(package):
    assert not verify_hash(package.data + b" ", package.doc_hash)


def test_hash_detects_replacement_with_same_size_file(package):
    other = os.urandom(len(package.data))
    assert len(other) == len(package.data)
    assert not verify_hash(other, package.doc_hash)


def test_modified_ciphertext_is_rejected_by_gcm_even_without_the_hash(system, package):
    _, _, reviewer = system
    fields = json.loads(package.data)
    enc_doc = bytearray(base64.b64decode(fields["enc_doc"]))
    enc_doc[10] ^= 0x01
    fields["enc_doc"] = base64.b64encode(bytes(enc_doc)).decode()
    tampered = json.dumps(fields, sort_keys=True, separators=(",", ":")).encode()
    with pytest.raises(InvalidTag):
        decrypt_document(reviewer, tampered)


def test_modified_wrapped_key_is_rejected(system, package):
    _, _, reviewer = system
    fields = json.loads(package.data)
    enc_key = bytearray(base64.b64decode(fields["enc_key"]))
    enc_key[-1] ^= 0x01                     # last byte belongs to the wrapped AES key
    fields["enc_key"] = base64.b64encode(bytes(enc_key)).decode()
    tampered = json.dumps(fields, sort_keys=True, separators=(",", ":")).encode()
    with pytest.raises(InvalidTag):
        decrypt_document(reviewer, tampered)


def test_changed_policy_text_is_rejected(system, package):
    _, msk, _ = system
    fields = json.loads(package.data)
    fields["policy"] = "Role=Reviewer AND JournalID=JIKI AND X=Y"
    tampered = json.dumps(fields, sort_keys=True, separators=(",", ":")).encode()
    with pytest.raises((PackageFormatError, InvalidTag, PolicyNotSatisfied)):
        decrypt_document(cpabe.keygen(msk, ["Role=Reviewer", "JournalID=JIKI", "X=Y"]), tampered)


@pytest.mark.parametrize("garbage", [b"", b"not json", b"{}", b'{"enc_doc":"!!","enc_key":"","policy":"A","iv":""}'])
def test_garbage_package_is_a_format_error(system, garbage):
    _, _, reviewer = system
    with pytest.raises(PackageFormatError):
        decrypt_document(reviewer, garbage)


def test_two_encryptions_of_same_pdf_differ(system):
    pk, _, _ = system
    a = encrypt_document(pk, b"same", POLICY)
    b = encrypt_document(pk, b"same", POLICY)
    assert a.data != b.data and a.doc_hash != b.doc_hash


@pytest.mark.parametrize("writer, reader", [("scratch", "library"), ("library", "scratch"), ("library", "library")])
def test_both_aes_engines_use_the_same_format(system, writer, reader):
    pk, _, reviewer = system
    package = encrypt_document(pk, PDF, POLICY, engine=writer)
    assert decrypt_document(reviewer, package.data, engine=reader) == PDF


def test_library_engine_also_rejects_modified_data(system):
    from app.crypto import gcm, gcm_lib
    key, iv = gcm.generate_key(), gcm.generate_iv()
    blob = bytearray(gcm_lib.gcm_encrypt(key, iv, b"secret", b"aad"))
    blob[0] ^= 1
    with pytest.raises(InvalidTag):
        gcm_lib.gcm_decrypt(key, iv, bytes(blob), b"aad")
