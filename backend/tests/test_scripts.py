from app import authority, priority
from app.chain import ChainRecord
from app.crypto import cpabe, hybrid
from app.db import Database
from scripts.rotate_authority import rotate
from scripts.verify_receipt import verify

import json

import pytest

POLICY = "Role=Reviewer AND JournalID=JIKI"


def test_rotation_replaces_keys_and_reissues_reviewers(tmp_path, db_settings):
    db = Database(db_settings)
    old_pk, old_msk = authority.load_or_create(tmp_path)
    attrs = ["Role=Reviewer", "JournalID=JIKI"]
    uid = db.create_user("rev", "hash", "reviewer")
    db.set_user_key(uid, attrs, cpabe.keygen(old_msk, attrs).to_dict())

    rotate(db, tmp_path)

    pk, _ = authority.load_or_create(tmp_path)
    assert pk.to_dict() != old_pk.to_dict()
    assert (tmp_path / "msk.json").stat().st_mode & 0o077 == 0
    assert len(list(tmp_path.glob("old-*/msk.json"))) == 1
    sk = cpabe.SecretKey.from_dict(json.loads(db.get_user(uid)["secret_key"]))
    package = hybrid.encrypt_document(pk, b"new paper", POLICY)
    assert hybrid.decrypt_document(sk, package.data) == b"new paper"
    with pytest.raises(hybrid.InvalidTag):                      # the leaked key no longer opens new papers
        hybrid.decrypt_document(cpabe.keygen(old_msk, attrs), package.data)


class OneRecord:
    def __init__(self, owner, record):
        self.owner, self.record = owner, record

    def get_manuscript(self, cid, owner):
        return self.record if owner == self.owner else None


def test_receipt_verification():
    owner, secret, pdf = "0x" + "11" * 20, priority.new_secret(), b"%PDF my idea"
    commitment = "0x" + priority.commitment(owner, secret, pdf).hex()
    chain = OneRecord(owner, ChainRecord("0x" + "aa" * 32, commitment, 1_700_000_000))
    receipt = {"cid": "bafy", "owner_wallet": owner, "secret": secret.hex()}
    ok, message = verify(receipt, pdf, chain)
    assert ok and "2023-11-14" in message
    assert not verify(receipt, pdf + b"!", chain)[0]
    assert not verify({**receipt, "secret": "00" * 32}, pdf, chain)[0]
    assert not verify({**receipt, "owner_wallet": "0x" + "22" * 20}, pdf, chain)[0]


def test_a_thief_with_a_copied_commitment_fails_verification():
    author, thief, secret, pdf = "0x" + "11" * 20, "0x" + "66" * 20, priority.new_secret(), b"%PDF my idea"
    copied = "0x" + priority.commitment(author, secret, pdf).hex()
    chain = OneRecord(thief, ChainRecord("0x" + "aa" * 32, copied, 1_600_000_000))       # earlier timestamp!
    assert not verify({"cid": "bafy", "owner_wallet": thief, "secret": secret.hex()}, pdf, chain)[0]
