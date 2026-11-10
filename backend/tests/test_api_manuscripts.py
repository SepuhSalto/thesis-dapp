import hashlib
import json
import os

import pytest
from fastapi.testclient import TestClient

from app import auth, manuscripts
from app.ipfs import IPFSError
from app.main import create_app

POLICY = "Role=Reviewer AND JournalID=JIKI"
PDF = b"%PDF-1.7\n" + os.urandom(3000) + b"\n%%EOF"
TX = "0x" + "ab" * 32


class FakeIPFS:
    """In-memory stand-in for Pinata."""

    def __init__(self):
        self.store = {}
        self.fail_upload = False

    def upload(self, data, name=""):
        if self.fail_upload:
            raise IPFSError("pinata is down")
        cid = "bafy" + hashlib.sha256(data).hexdigest()[:40]
        self.store[cid] = data
        return cid

    def download(self, cid):
        if cid not in self.store:
            raise IPFSError("not found")
        return self.store[cid]


@pytest.fixture()
def env(tmp_path, db_settings):
    ipfs = FakeIPFS()
    app = create_app(tmp_path, db_settings, ipfs=ipfs)
    client = TestClient(app)
    app.state.db.create_user("admin", auth.hash_password("adminpass1"), "admin")
    return client, app, ipfs


def register(client, username, role):
    r = client.post("/api/auth/register", json={"username": username, "password": "password123", "role": role})
    assert r.status_code == 201, r.text
    return r.json()["id"]


def login(client, username):
    r = client.post("/api/auth/login", json={"username": username, "password": "password123" if username != "admin" else "adminpass1"})
    assert r.status_code == 200, r.text
    return {"Authorization": "Bearer " + r.json()["token"]}


def issue_key(client, user_id, attributes):
    admin = login(client, "admin")
    r = client.post(f"/api/admin/users/{user_id}/key", headers=admin, json={"attributes": attributes})
    assert r.status_code == 200, r.text


def upload(client, headers, pdf=PDF, title="My paper", policy=POLICY, filename="paper.pdf"):
    return client.post("/api/manuscripts", headers=headers,
                       data={"title": title, "policy": policy},
                       files={"file": (filename, pdf, "application/pdf")})


@pytest.fixture()
def world(env):
    client, app, ipfs = env
    register(client, "res1", "researcher")
    register(client, "res2", "researcher")
    ok_id = register(client, "rev_ok", "reviewer")
    other_id = register(client, "rev_other", "reviewer")
    register(client, "rev_nokey", "reviewer")
    issue_key(client, ok_id, ["Role=Reviewer", "JournalID=JIKI"])
    issue_key(client, other_id, ["Role=Reviewer", "JournalID=JTECH"])
    return client, app, ipfs, {n: login(client, n) for n in ("admin", "res1", "res2", "rev_ok", "rev_other", "rev_nokey")}


def user_id(client, h, username):
    users = client.get("/api/admin/users", headers=h["admin"]).json()
    return [u["id"] for u in users if u["username"] == username][0]


def assign(client, h, cid, *names, tx=TX):
    """Admin records an on-chain reviewer assignment (the tests skip the real transaction)."""
    for name in names:
        r = client.post(f"/api/manuscripts/{cid}/assign", headers=h["admin"],
                        json={"reviewer_id": user_id(client, h, name), "tx_hash": tx})
        assert r.status_code == 200, r.text


def upload_assigned(client, h, **kw):
    """Upload as res1 and assign all three test reviewers."""
    cid = upload(client, h["res1"], **kw).json()["cid"]
    assign(client, h, cid, "rev_ok", "rev_other", "rev_nokey")
    return cid


# ------------------------------------------------------------------------- upload
def test_upload_encrypts_pins_and_records(world):
    client, app, ipfs, h = world
    r = upload(client, h["res1"])
    assert r.status_code == 201, r.text
    m = r.json()
    assert m["owner"] == "res1" and m["policy"] == POLICY and m["tx_hash"] is None
    package = ipfs.store[m["cid"]]
    assert m["doc_hash"] == "0x" + hashlib.sha256(package).hexdigest()
    assert PDF[:100] not in package and b"%PDF" not in package          # only ciphertext reaches IPFS


def test_upload_requires_researcher_role_and_login(world):
    client, _, _, h = world
    assert upload(client, h["rev_ok"]).status_code == 403
    assert client.post("/api/manuscripts", data={"title": "t", "policy": POLICY},
                       files={"file": ("a.pdf", PDF, "application/pdf")}).status_code == 401


def test_upload_rejects_non_pdf(world):
    client, _, _, h = world
    assert upload(client, h["res1"], pdf=b"hello, not a pdf").status_code == 415


def test_upload_rejects_oversized_file(world, monkeypatch):
    client, _, _, h = world
    monkeypatch.setattr(manuscripts, "MAX_PDF_BYTES", 100)
    assert upload(client, h["res1"]).status_code == 413


@pytest.mark.parametrize("policy", ["", "A AND", "(A=B", "bad attr", "Role=Reviewer AND", "x"])
def test_upload_rejects_bad_policies(world, policy):
    client, _, _, h = world
    assert upload(client, h["res1"], policy=policy).status_code == 422


def test_upload_rejects_too_many_attributes(world):
    client, _, _, h = world
    policy = " AND ".join(f"A{i}=v" for i in range(21))
    assert upload(client, h["res1"], policy=policy).status_code == 422


def test_ipfs_failure_gives_502_and_nothing_is_recorded(world):
    client, app, ipfs, h = world
    ipfs.fail_upload = True
    assert upload(client, h["res1"]).status_code == 502
    assert client.get("/api/manuscripts", headers=h["res1"]).json() == []


# --------------------------------------------------------------------------- list
def test_researchers_see_only_their_own_manuscripts(world):
    client, _, _, h = world
    upload(client, h["res1"], title="one")
    upload(client, h["res2"], title="two")
    mine = client.get("/api/manuscripts", headers=h["res1"]).json()
    assert [m["title"] for m in mine] == ["one"]


def test_reviewers_get_match_flags(world):
    client, _, _, h = world
    cid = upload_assigned(client, h)
    flags = {n: [m for m in client.get("/api/manuscripts", headers=h[n]).json() if m["cid"] == cid][0]["match"]
             for n in ("rev_ok", "rev_other", "rev_nokey")}
    assert flags == {"rev_ok": True, "rev_other": False, "rev_nokey": False}


def test_get_single_manuscript_respects_ownership(world):
    client, _, _, h = world
    cid = upload(client, h["res1"]).json()["cid"]
    assert client.get(f"/api/manuscripts/{cid}", headers=h["res1"]).status_code == 200
    assert client.get(f"/api/manuscripts/{cid}", headers=h["res2"]).status_code == 403
    assert client.get("/api/manuscripts/doesnotexist123", headers=h["res1"]).status_code == 404


# -------------------------------------------------------------------------- anchor
def test_anchor_records_transaction_hash(world):
    client, _, _, h = world
    cid = upload(client, h["res1"]).json()["cid"]
    r = client.post(f"/api/manuscripts/{cid}/anchor", headers=h["res1"], json={"tx_hash": TX})
    assert r.status_code == 200 and r.json()["tx_hash"] == TX
    assert client.get("/api/manuscripts", headers=h["res1"]).json()[0]["tx_hash"] == TX


def test_anchor_validation_and_ownership(world):
    client, _, _, h = world
    cid = upload(client, h["res1"]).json()["cid"]
    assert client.post(f"/api/manuscripts/{cid}/anchor", headers=h["res1"], json={"tx_hash": "0x12"}).status_code == 422
    assert client.post(f"/api/manuscripts/{cid}/anchor", headers=h["res2"], json={"tx_hash": TX}).status_code == 404


# ------------------------------------------------------------------------ download
def test_authorized_reviewer_downloads_the_exact_pdf(world):
    client, _, _, h = world
    cid = upload_assigned(client, h)
    r = client.get(f"/api/manuscripts/{cid}/download", headers=h["rev_ok"])
    assert r.status_code == 200
    assert r.headers["content-type"] == "application/pdf"
    assert r.content == PDF


def test_wrong_attributes_get_access_denied_with_details(world):
    client, _, _, h = world
    cid = upload_assigned(client, h)
    r = client.get(f"/api/manuscripts/{cid}/download", headers=h["rev_other"])
    assert r.status_code == 403
    detail = r.json()["detail"]
    assert detail["error"] == "access_denied"
    assert detail["required_policy"] == POLICY
    assert detail["your_attributes"] == ["Role=Reviewer", "JournalID=JTECH"]


def test_reviewer_without_key_is_refused(world):
    client, _, _, h = world
    cid = upload_assigned(client, h)
    assert client.get(f"/api/manuscripts/{cid}/download", headers=h["rev_nokey"]).status_code == 403


def test_researcher_and_anonymous_cannot_download(world):
    client, _, _, h = world
    cid = upload_assigned(client, h)
    assert client.get(f"/api/manuscripts/{cid}/download", headers=h["res1"]).status_code == 403
    assert client.get(f"/api/manuscripts/{cid}/download").status_code == 401


def test_unknown_manuscript_is_404(world):
    client, _, _, h = world
    assert client.get("/api/manuscripts/nothing123456/download", headers=h["rev_ok"]).status_code == 404


def test_modified_ciphertext_on_ipfs_is_detected(world):
    """Security scenario 2: someone changes the stored file; the recorded hash no longer matches."""
    client, _, ipfs, h = world
    cid = upload_assigned(client, h)
    original = ipfs.store[cid]

    flipped = bytearray(original); flipped[len(flipped) // 2] ^= 1
    for tampered in (bytes(flipped), original + b" ", os.urandom(len(original))):
        ipfs.store[cid] = tampered
        r = client.get(f"/api/manuscripts/{cid}/download", headers=h["rev_ok"])
        assert r.status_code == 409 and "integrity" in r.json()["detail"]


def test_or_policy_lets_either_journal_in(world):
    client, _, _, h = world
    policy = "Role=Reviewer AND (JournalID=JIKI OR JournalID=JTECH)"
    cid = upload_assigned(client, h, policy=policy)
    for n in ("rev_ok", "rev_other"):
        assert client.get(f"/api/manuscripts/{cid}/download", headers=h[n]).content == PDF


def test_revoked_key_stops_downloads(world):
    client, _, _, h = world
    cid = upload_assigned(client, h)
    admin = login(client, "admin")
    uid = [u for u in client.get("/api/admin/users", headers=admin).json() if u["username"] == "rev_ok"][0]["id"]
    client.delete(f"/api/admin/users/{uid}/key", headers=admin)
    assert client.get(f"/api/manuscripts/{cid}/download", headers=h["rev_ok"]).status_code == 403


# ---------------------------------------------------------------------- assignments
def test_reviewer_sees_only_assigned_manuscripts(world):
    client, _, _, h = world
    cid_a = upload(client, h["res1"], title="assigned").json()["cid"]
    upload(client, h["res1"], title="not assigned")
    assign(client, h, cid_a, "rev_ok")
    titles = [m["title"] for m in client.get("/api/manuscripts", headers=h["rev_ok"]).json()]
    assert titles == ["assigned"]
    assert client.get("/api/manuscripts", headers=h["rev_other"]).json() == []


def test_unassigned_reviewer_is_blocked_everywhere_even_with_a_matching_key(world):
    client, _, _, h = world
    cid = upload(client, h["res1"]).json()["cid"]           # rev_ok has the right key but is NOT assigned
    for path in (f"/api/manuscripts/{cid}", f"/api/manuscripts/{cid}/package", f"/api/manuscripts/{cid}/download"):
        assert client.get(path, headers=h["rev_ok"]).status_code == 403, path


def test_assign_requires_admin(world):
    client, _, _, h = world
    cid = upload(client, h["res1"]).json()["cid"]
    body = {"reviewer_id": user_id(client, h, "rev_ok"), "tx_hash": TX}
    for who in ("res1", "rev_ok"):
        assert client.post(f"/api/manuscripts/{cid}/assign", headers=h[who], json=body).status_code == 403
    assert client.post(f"/api/manuscripts/{cid}/assign", json=body).status_code == 401


def test_assign_validation(world):
    client, _, _, h = world
    cid = upload(client, h["res1"]).json()["cid"]
    ok_id = user_id(client, h, "rev_ok")
    url = f"/api/manuscripts/{cid}/assign"
    assert client.post("/api/manuscripts/nothing123456/assign", headers=h["admin"],
                       json={"reviewer_id": ok_id, "tx_hash": TX}).status_code == 404
    assert client.post(url, headers=h["admin"], json={"reviewer_id": 99999, "tx_hash": TX}).status_code == 404
    assert client.post(url, headers=h["admin"],
                       json={"reviewer_id": user_id(client, h, "res2"), "tx_hash": TX}).status_code == 400
    assert client.post(url, headers=h["admin"], json={"reviewer_id": ok_id, "tx_hash": "0x12"}).status_code == 422


def test_assigning_twice_is_harmless_and_updates_the_transaction(world):
    client, _, _, h = world
    cid = upload(client, h["res1"]).json()["cid"]
    assign(client, h, cid, "rev_ok")
    second = "0x" + "cd" * 32
    assign(client, h, cid, "rev_ok", tx=second)
    admin_view = [m for m in client.get("/api/manuscripts", headers=h["admin"]).json() if m["cid"] == cid][0]
    assert len(admin_view["reviewers"]) == 1 and admin_view["reviewers"][0]["tx_hash"] == second


def test_admin_and_researcher_see_assignment_info(world):
    client, _, _, h = world
    cid = upload_assigned(client, h)
    mine = client.get("/api/manuscripts", headers=h["res1"]).json()[0]
    assert mine["reviewer_count"] == 3 and "reviewers" not in mine          # owners see only the count
    admin_view = client.get("/api/manuscripts", headers=h["admin"]).json()[0]
    assert sorted(r["username"] for r in admin_view["reviewers"]) == ["rev_nokey", "rev_ok", "rev_other"]


def test_reviewer_detail_includes_match_flag(world):
    client, _, _, h = world
    cid = upload_assigned(client, h)
    assert client.get(f"/api/manuscripts/{cid}", headers=h["rev_ok"]).json()["match"] is True
    assert client.get(f"/api/manuscripts/{cid}", headers=h["rev_other"]).json()["match"] is False


# ------------------------------------------------------------------------ package
def test_package_endpoint_returns_the_exact_stored_bytes(world):
    client, _, ipfs, h = world
    cid = upload_assigned(client, h)
    doc_hash = client.get(f"/api/manuscripts/{cid}", headers=h["res1"]).json()["doc_hash"]
    for who in ("res1", "admin", "rev_ok", "rev_other"):     # a reviewer can fetch it even without a matching key
        r = client.get(f"/api/manuscripts/{cid}/package", headers=h[who])
        assert r.status_code == 200 and r.content == ipfs.store[cid]
        assert "0x" + hashlib.sha256(r.content).hexdigest() == doc_hash


def test_package_endpoint_access_rules(world):
    client, _, _, h = world
    cid = upload_assigned(client, h)
    assert client.get(f"/api/manuscripts/{cid}/package", headers=h["res2"]).status_code == 403
    assert client.get(f"/api/manuscripts/{cid}/package").status_code == 401
    assert client.get("/api/manuscripts/nothing123456/package", headers=h["admin"]).status_code == 404


# -------------------------------------------------------------------------- wallet
def test_user_can_set_wallet_and_it_shows_in_me(world):
    client, _, _, h = world
    wallet = "0x" + "ab" * 20
    r = client.put("/api/auth/wallet", headers=h["rev_ok"], json={"wallet_address": wallet})
    assert r.status_code == 200 and r.json()["wallet_address"] == wallet
    assert client.get("/api/auth/me", headers=h["rev_ok"]).json()["wallet_address"] == wallet


def test_wallet_validation_and_auth(world):
    client, _, _, h = world
    assert client.put("/api/auth/wallet", headers=h["rev_ok"], json={"wallet_address": "0x123"}).status_code == 422
    assert client.put("/api/auth/wallet", json={"wallet_address": "0x" + "ab" * 20}).status_code == 401