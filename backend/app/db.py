"""MySQL / MariaDB storage through PyMySQL (one short-lived connection per call)."""

import json
import time
from contextlib import contextmanager
from typing import List, Optional

import pymysql
from pymysql.cursors import DictCursor

SCHEMA = [
    """
    CREATE TABLE IF NOT EXISTS users (
        id             INT AUTO_INCREMENT PRIMARY KEY,
        username       VARCHAR(32) NOT NULL UNIQUE,
        password_hash  VARCHAR(255) NOT NULL,
        role           ENUM('admin', 'researcher', 'reviewer') NOT NULL,
        wallet_address VARCHAR(42) NULL,
        attributes     TEXT NULL,
        secret_key     MEDIUMTEXT NULL,
        created_at     BIGINT NOT NULL
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
    """,
    """
    CREATE TABLE IF NOT EXISTS sessions (
        token_hash CHAR(64) PRIMARY KEY,
        user_id    INT NOT NULL,
        expires_at BIGINT NOT NULL,
        FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
    """,
    """
    CREATE TABLE IF NOT EXISTS manuscripts (
        id         INT AUTO_INCREMENT PRIMARY KEY,
        cid        VARCHAR(100) NOT NULL UNIQUE,
        title      VARCHAR(200) NOT NULL,
        policy     VARCHAR(1000) NOT NULL,
        doc_hash   CHAR(66) NOT NULL,
        owner_id   INT NOT NULL,
        tx_hash    CHAR(66) NULL,
        created_at BIGINT NOT NULL,
        FOREIGN KEY (owner_id) REFERENCES users (id) ON DELETE CASCADE
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
    """,
    """
    CREATE TABLE IF NOT EXISTS assignments (
        id            INT AUTO_INCREMENT PRIMARY KEY,
        manuscript_id INT NOT NULL,
        reviewer_id   INT NOT NULL,
        tx_hash       CHAR(66) NULL,
        created_at    BIGINT NOT NULL,
        UNIQUE KEY one_assignment (manuscript_id, reviewer_id),
        FOREIGN KEY (manuscript_id) REFERENCES manuscripts (id) ON DELETE CASCADE,
        FOREIGN KEY (reviewer_id) REFERENCES users (id) ON DELETE CASCADE
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
    """,
]

# columns added after the first version; existing databases get them on the next start
NEW_COLUMNS = [
    ("manuscripts", "owner_wallet", "VARCHAR(42) NULL"),
    ("manuscripts", "commitment", "CHAR(66) NULL"),
    ("manuscripts", "receipt_secret", "CHAR(64) NULL"),
    ("assignments", "reviewer_wallet", "VARCHAR(42) NULL"),
]

_DUPLICATE_ENTRY = 1062


class DatabaseUnavailable(RuntimeError):
    """Could not connect to the MySQL/MariaDB server."""


class UsernameTaken(Exception):
    """A user with this username already exists."""


class ManuscriptExists(Exception):
    """A manuscript with this CID is already recorded."""


class Database:
    def __init__(self, settings: dict):
        if not settings.get("user"):
            raise DatabaseUnavailable("DB_USER is empty - set the DB_* values in thesis-dapp/.env")
        self._settings = dict(settings)
        with self._conn() as conn, conn.cursor() as cur:
            for statement in SCHEMA:
                cur.execute(statement)
            for table, column, definition in NEW_COLUMNS:
                cur.execute("SELECT 1 FROM information_schema.columns WHERE table_schema = DATABASE() "
                            "AND table_name = %s AND column_name = %s", (table, column))
                if cur.fetchone() is None:
                    cur.execute(f"ALTER TABLE {table} ADD COLUMN {column} {definition}")

    @contextmanager
    def _conn(self):
        s = self._settings
        try:
            conn = pymysql.connect(
                host=s["host"], port=s["port"], user=s["user"], password=s["password"],
                database=s["database"], charset="utf8mb4", cursorclass=DictCursor,
                autocommit=False, connect_timeout=5,
            )
        except pymysql.err.OperationalError as exc:
            raise DatabaseUnavailable(
                f"cannot connect to MySQL/MariaDB at {s['host']}:{s['port']} "
                f"(database '{s['database']}', user '{s['user']}'): {exc.args[-1]}. "
                "Is the server running (sudo systemctl status mariadb)? Check the DB_* values in .env."
            ) from exc
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def _one(self, sql: str, params=()):
        with self._conn() as conn, conn.cursor() as cur:
            cur.execute(sql, params)
            return cur.fetchone()

    def _all(self, sql: str, params=()):
        with self._conn() as conn, conn.cursor() as cur:
            cur.execute(sql, params)
            return list(cur.fetchall())

    def _run(self, sql: str, params=()):
        with self._conn() as conn, conn.cursor() as cur:
            cur.execute(sql, params)
            return cur.lastrowid

    # ------------------------------------------------------------------ users
    def create_user(self, username: str, password_hash: str, role: str,
                    wallet_address: Optional[str] = None) -> int:
        try:
            return self._run(
                "INSERT INTO users (username, password_hash, role, wallet_address, created_at) "
                "VALUES (%s, %s, %s, %s, %s)",
                (username, password_hash, role, wallet_address, int(time.time())),
            )
        except pymysql.err.IntegrityError as exc:
            if exc.args and exc.args[0] == _DUPLICATE_ENTRY:
                raise UsernameTaken(username) from exc
            raise

    def get_user(self, user_id: int) -> Optional[dict]:
        return self._one("SELECT * FROM users WHERE id = %s", (user_id,))

    def get_user_by_username(self, username: str) -> Optional[dict]:
        return self._one("SELECT * FROM users WHERE username = %s", (username,))

    def list_users(self) -> List[dict]:
        return self._all("SELECT * FROM users ORDER BY id")

    def set_user_key(self, user_id: int, attributes: List[str], secret_key: dict) -> None:
        self._run("UPDATE users SET attributes = %s, secret_key = %s WHERE id = %s",
                  (json.dumps(attributes), json.dumps(secret_key), user_id))

    def clear_user_key(self, user_id: int) -> None:
        self._run("UPDATE users SET attributes = NULL, secret_key = NULL WHERE id = %s", (user_id,))

    def set_user_wallet(self, user_id: int, wallet_address: str) -> None:
        self._run("UPDATE users SET wallet_address = %s WHERE id = %s", (wallet_address, user_id))

    # --------------------------------------------------------------- sessions
    def create_session(self, token_hash: str, user_id: int, ttl_seconds: int) -> None:
        self._run("INSERT INTO sessions (token_hash, user_id, expires_at) VALUES (%s, %s, %s)",
                  (token_hash, user_id, int(time.time()) + ttl_seconds))

    def get_session_user(self, token_hash: str) -> Optional[dict]:
        return self._one(
            "SELECT users.* FROM sessions JOIN users ON users.id = sessions.user_id "
            "WHERE sessions.token_hash = %s AND sessions.expires_at > %s",
            (token_hash, int(time.time())),
        )

    def delete_session(self, token_hash: str) -> None:
        self._run("DELETE FROM sessions WHERE token_hash = %s", (token_hash,))

    # ------------------------------------------------------------ manuscripts
    def create_manuscript(self, cid: str, title: str, policy: str, doc_hash: str, owner_id: int,
                          owner_wallet: str, commitment: str, receipt_secret: str) -> int:
        try:
            return self._run(
                "INSERT INTO manuscripts (cid, title, policy, doc_hash, owner_id, owner_wallet, commitment, "
                "receipt_secret, created_at) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)",
                (cid, title, policy, doc_hash, owner_id, owner_wallet, commitment, receipt_secret, int(time.time())),
            )
        except pymysql.err.IntegrityError as exc:
            if exc.args and exc.args[0] == _DUPLICATE_ENTRY:
                raise ManuscriptExists(cid) from exc
            raise

    def get_manuscript_by_cid(self, cid: str) -> Optional[dict]:
        return self._one(
            "SELECT manuscripts.*, users.username AS owner FROM manuscripts "
            "JOIN users ON users.id = manuscripts.owner_id WHERE manuscripts.cid = %s",
            (cid,),
        )

    def list_manuscripts(self, owner_id: Optional[int] = None) -> List[dict]:
        base = ("SELECT manuscripts.*, users.username AS owner FROM manuscripts "
                "JOIN users ON users.id = manuscripts.owner_id")
        if owner_id is None:
            return self._all(base + " ORDER BY manuscripts.id DESC")
        return self._all(base + " WHERE manuscripts.owner_id = %s ORDER BY manuscripts.id DESC", (owner_id,))

    def set_manuscript_tx(self, cid: str, tx_hash: str) -> None:
        self._run("UPDATE manuscripts SET tx_hash = %s WHERE cid = %s", (tx_hash, cid))

    # ------------------------------------------------------------ assignments
    def assign_reviewer(self, manuscript_id: int, reviewer_id: int, tx_hash: Optional[str],
                        reviewer_wallet: str) -> None:
        """Record (or update the transaction of) a reviewer assignment. Assigning twice is harmless."""
        existing = self._one("SELECT id FROM assignments WHERE manuscript_id = %s AND reviewer_id = %s",
                             (manuscript_id, reviewer_id))
        if existing:
            self._run("UPDATE assignments SET tx_hash = %s, reviewer_wallet = %s WHERE id = %s",
                      (tx_hash, reviewer_wallet, existing["id"]))
        else:
            self._run("INSERT INTO assignments (manuscript_id, reviewer_id, tx_hash, reviewer_wallet, created_at) "
                      "VALUES (%s, %s, %s, %s, %s)",
                      (manuscript_id, reviewer_id, tx_hash, reviewer_wallet, int(time.time())))

    def get_assignment(self, manuscript_id: int, reviewer_id: int) -> Optional[dict]:
        return self._one("SELECT * FROM assignments WHERE manuscript_id = %s AND reviewer_id = %s",
                         (manuscript_id, reviewer_id))

    def is_assigned(self, manuscript_id: int, reviewer_id: int) -> bool:
        return self.get_assignment(manuscript_id, reviewer_id) is not None

    def list_assignments(self) -> List[dict]:
        return self._all(
            "SELECT assignments.manuscript_id, assignments.reviewer_id, assignments.tx_hash, "
            "users.username AS reviewer, users.wallet_address AS wallet_address "
            "FROM assignments JOIN users ON users.id = assignments.reviewer_id ORDER BY assignments.id")

    def list_assigned_manuscripts(self, reviewer_id: int) -> List[dict]:
        return self._all(
            "SELECT manuscripts.*, users.username AS owner FROM assignments "
            "JOIN manuscripts ON manuscripts.id = assignments.manuscript_id "
            "JOIN users ON users.id = manuscripts.owner_id "
            "WHERE assignments.reviewer_id = %s ORDER BY manuscripts.id DESC", (reviewer_id,))

    # ------------------------------------------------------------- test helper
    def wipe_all_data(self) -> None:
        """Delete every row. Only the tests call this, and only on the *_test database."""
        with self._conn() as conn, conn.cursor() as cur:
            cur.execute("DELETE FROM sessions")
            cur.execute("DELETE FROM assignments")
            cur.execute("DELETE FROM manuscripts")
            cur.execute("DELETE FROM users")
            cur.execute("ALTER TABLE users AUTO_INCREMENT = 1")