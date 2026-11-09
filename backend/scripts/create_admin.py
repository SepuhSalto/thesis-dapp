"""Create the administrator (Attribute Authority) account.

Run from the backend folder:   python -m scripts.create_admin
"""

import getpass
import sys

from app import auth, config
from app.db import Database, UsernameTaken

db = Database(config.db_settings())

username = input("Admin username: ").strip()
password = getpass.getpass("Admin password (min 8 characters): ")
if len(password) < 8:
    sys.exit("Password too short.")

try:
    db.create_user(username, auth.hash_password(password), "admin")
except UsernameTaken:
    sys.exit("That username already exists.")
print(f"Admin '{username}' created.")