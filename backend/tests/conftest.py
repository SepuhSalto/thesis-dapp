import os

import pytest

from app import config
from app.db import Database


@pytest.fixture()
def db_settings():
    """Connection settings for the TEST database. Wiped before every test that uses it."""
    settings = config.db_settings()
    settings["database"] = os.environ.get("DB_TEST_NAME", "thesis_dapp_test")
    if settings["database"] == os.environ.get("DB_NAME", "thesis_dapp") or not settings["database"].endswith("_test"):
        pytest.fail("Refusing to run: the test database name must end with _test and differ from DB_NAME.")
    Database(settings).wipe_all_data()
    return settings