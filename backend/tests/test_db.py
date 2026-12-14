import pytest

from app.db import Database, DatabaseUnavailable, UsernameTaken


def test_duplicate_username_raises(db_settings):
    db = Database(db_settings)
    db.create_user("alice", "hash", "reviewer")
    with pytest.raises(UsernameTaken):
        db.create_user("alice", "hash2", "researcher")


def test_user_roundtrip_and_missing_user(db_settings):
    db = Database(db_settings)
    uid = db.create_user("bob", "hash", "researcher", "0x" + "cd" * 20)
    row = db.get_user(uid)
    assert row["username"] == "bob" and row["role"] == "researcher"
    assert db.get_user(999999) is None
    assert db.get_user_by_username("nobody") is None


def test_session_valid_then_expired(db_settings):
    db = Database(db_settings)
    uid = db.create_user("carol", "hash", "reviewer")
    db.create_session("a" * 64, uid, ttl_seconds=3600)
    db.create_session("b" * 64, uid, ttl_seconds=-10)
    assert db.get_session_user("a" * 64)["username"] == "carol"
    assert db.get_session_user("b" * 64) is None
    db.delete_session("a" * 64)
    assert db.get_session_user("a" * 64) is None


def test_key_storage_roundtrip(db_settings):
    db = Database(db_settings)
    uid = db.create_user("dave", "hash", "reviewer")
    db.set_user_key(uid, ["A=B"], {"x": 1})
    assert db.get_user(uid)["secret_key"] is not None
    db.clear_user_key(uid)
    assert db.get_user(uid)["secret_key"] is None


# These two tests do not need a running database server.
def test_unreachable_server_gives_a_helpful_error_without_the_password():
    settings = {"host": "127.0.0.1", "port": 1, "user": "u", "password": "SuperSecret123", "database": "d"}
    with pytest.raises(DatabaseUnavailable) as err:
        Database(settings)
    assert "systemctl status mariadb" in str(err.value)
    assert "SuperSecret123" not in str(err.value)


def test_missing_db_user_is_reported():
    with pytest.raises(DatabaseUnavailable):
        Database({"host": "127.0.0.1", "port": 3306, "user": "", "password": "", "database": "d"})


def test_an_old_database_gets_the_new_columns(db_settings):
    db = Database(db_settings)
    db._run("ALTER TABLE manuscripts DROP COLUMN commitment")
    db = Database(db_settings)                                    # like restarting the backend
    assert db._one("SHOW COLUMNS FROM manuscripts LIKE 'commitment'") is not None
