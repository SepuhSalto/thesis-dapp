import pytest
from fastapi.testclient import TestClient

from app import auth
from app.main import create_app


@pytest.fixture()
def env(tmp_path, db_settings):
    app = create_app(tmp_path, db_settings)
    client = TestClient(app)
    admin_id = app.state.db.create_user("admin", auth.hash_password("adminpass1"), "admin")
    return client, app, admin_id


def login(client, username, password):
    r = client.post("/api/auth/login", json={"username": username, "password": password})
    assert r.status_code == 200, r.text
    return {"Authorization": "Bearer " + r.json()["token"]}


def register(client, username="rev1", role="reviewer", wallet=None, password="password123"):
    body = {"username": username, "password": password, "role": role}
    if wallet:
        body["wallet_address"] = wallet
    return client.post("/api/auth/register", json=body)


WALLET = "0x" + "ab" * 20


def test_health_and_public_key(env):
    client, _, _ = env
    assert client.get("/api/health").json() == {"status": "ok"}
    pk = client.get("/api/public-key").json()
    assert set(pk) == {"h", "egg"}


def test_register_login_me(env):
    client, _, _ = env
    r = register(client, wallet=WALLET)
    assert r.status_code == 201 and r.json()["role"] == "reviewer"
    headers = login(client, "rev1", "password123")
    me = client.get("/api/auth/me", headers=headers).json()
    assert me["username"] == "rev1" and me["has_key"] is False


def test_password_is_not_stored_in_plain_text(env):
    _, app, _ = env
    register(env[0])
    stored = app.state.db.get_user_by_username("rev1")["password_hash"]
    assert "password123" not in stored and stored.startswith("scrypt$")


def test_duplicate_username_conflict(env):
    client, _, _ = env
    register(client)
    assert register(client).status_code == 409


@pytest.mark.parametrize("body", [
    {"username": "ab", "password": "password123", "role": "reviewer"},            # too short
    {"username": "ok_name", "password": "short", "role": "reviewer"},             # password too short
    {"username": "ok_name", "password": "password123", "role": "admin"},          # cannot self-register as admin
    {"username": "ok_name", "password": "password123", "role": "reviewer", "wallet_address": "0x123"},
])
def test_register_validation(env, body):
    assert env[0].post("/api/auth/register", json=body).status_code == 422


def test_wrong_password_and_unknown_user_look_the_same(env):
    client, _, _ = env
    register(client)
    a = client.post("/api/auth/login", json={"username": "rev1", "password": "nope-nope"})
    b = client.post("/api/auth/login", json={"username": "ghost", "password": "nope-nope"})
    assert a.status_code == b.status_code == 401 and a.json() == b.json()


def test_endpoints_need_a_valid_token(env):
    client, _, _ = env
    assert client.get("/api/auth/me").status_code == 401
    assert client.get("/api/auth/me", headers={"Authorization": "Bearer nonsense"}).status_code == 401


def test_logout_invalidates_token(env):
    client, _, _ = env
    register(client)
    headers = login(client, "rev1", "password123")
    assert client.post("/api/auth/logout", headers=headers).status_code == 204
    assert client.get("/api/auth/me", headers=headers).status_code == 401


def test_only_admin_can_use_admin_endpoints(env):
    client, _, _ = env
    register(client)
    headers = login(client, "rev1", "password123")
    assert client.get("/api/admin/users", headers=headers).status_code == 403


def test_admin_issues_key_and_secret_never_leaks(env):
    client, app, _ = env
    reviewer_id = register(client, wallet=WALLET).json()["id"]
    admin = login(client, "admin", "adminpass1")

    r = client.post(f"/api/admin/users/{reviewer_id}/key", headers=admin,
                    json={"attributes": ["Role=Reviewer", "JournalID=JIKI"]})
    assert r.status_code == 200
    body = r.json()
    assert body["has_key"] is True and body["attributes"] == ["Role=Reviewer", "JournalID=JIKI"]
    assert "secret_key" not in body and "components" not in r.text

    listing = client.get("/api/admin/users", headers=admin)
    assert "components" not in listing.text and "secret_key" not in listing.text
    stored = app.state.db.get_user(reviewer_id)["secret_key"]
    assert stored is not None                       # it IS stored in the profile

    me = client.get("/api/auth/me", headers=login(client, "rev1", "password123"))
    assert "components" not in me.text and me.json()["has_key"] is True


def test_issued_key_really_decrypts(env):
    from app.crypto import cpabe
    import json
    client, app, _ = env
    reviewer_id = register(client).json()["id"]
    admin = login(client, "admin", "adminpass1")
    client.post(f"/api/admin/users/{reviewer_id}/key", headers=admin,
                json={"attributes": ["Role=Reviewer", "JournalID=JIKI"]})
    sk = cpabe.SecretKey.from_dict(json.loads(app.state.db.get_user(reviewer_id)["secret_key"]))
    pk = cpabe.PublicKey.from_dict(client.get("/api/public-key").json())
    m = cpabe.random_message()
    ct = cpabe.encrypt(pk, m, "Role=Reviewer AND JournalID=JIKI")
    assert cpabe.decrypt(sk, ct) == m


@pytest.mark.parametrize("attrs", [[], ["bad attribute"], ["A=B", "C D=E"], ["AND"], ["(x)=y"], ["noequals"]])
def test_bad_attributes_rejected(env, attrs):
    client, _, _ = env
    reviewer_id = register(client).json()["id"]
    admin = login(client, "admin", "adminpass1")
    r = client.post(f"/api/admin/users/{reviewer_id}/key", headers=admin, json={"attributes": attrs})
    assert r.status_code == 422


def test_keys_only_for_reviewers_and_unknown_users(env):
    client, _, admin_id = env
    researcher_id = register(client, "res1", "researcher").json()["id"]
    admin = login(client, "admin", "adminpass1")
    assert client.post(f"/api/admin/users/{researcher_id}/key", headers=admin,
                       json={"attributes": ["A=B"]}).status_code == 400
    assert client.post("/api/admin/users/9999/key", headers=admin,
                       json={"attributes": ["A=B"]}).status_code == 404


def test_revoke_key(env):
    client, _, _ = env
    reviewer_id = register(client).json()["id"]
    admin = login(client, "admin", "adminpass1")
    client.post(f"/api/admin/users/{reviewer_id}/key", headers=admin, json={"attributes": ["A=B"]})
    assert client.delete(f"/api/admin/users/{reviewer_id}/key", headers=admin).status_code == 204
    me = client.get("/api/auth/me", headers=login(client, "rev1", "password123")).json()
    assert me["has_key"] is False and me["attributes"] == []


def test_authority_keys_persist_between_restarts(tmp_path, db_settings):
    a = create_app(tmp_path, db_settings)
    b = create_app(tmp_path, db_settings)
    assert a.state.pk.to_dict() == b.state.pk.to_dict()


def test_username_with_spaces_is_allowed_and_can_log_in(env):
    client, _, _ = env
    assert register(client, username="Mirza Ali Fahlevi").status_code == 201
    headers = login(client, "Mirza Ali Fahlevi", "password123")   # login() itself asserts a 200
    assert client.get("/api/auth/me", headers=headers).json()["username"] == "Mirza Ali Fahlevi"


@pytest.mark.parametrize("name", [" leading", "trailing ", "two  spaces", "   ", "x" * 33])
def test_badly_placed_spaces_are_rejected(env, name):
    client, _, _ = env
    assert register(client, username=name).status_code == 422