"""Replace the Attribute Authority's keys and reissue every reviewer key.

Run from the backend folder, with the backend stopped:   python -m scripts.rotate_authority

- The current keys in authority_keys/ are kept in authority_keys/old-<time>/.
- Every reviewer who has a key gets a new one with the same attributes.
- Manuscripts uploaded before this can NOT be opened with the new keys. Their authors must upload them again.
"""

import json
import sys
import time

from app import authority, config
from app.crypto import cpabe
from app.db import Database
from app.main import DEFAULT_DATA_DIR


def rotate(db: Database, data_dir):
    existing = [data_dir / n for n in ("pk.json", "msk.json") if (data_dir / n).exists()]
    if existing:
        backup = data_dir / f"old-{time.strftime('%Y%m%d-%H%M%S')}"
        backup.mkdir(mode=0o700)
        for path in existing:
            path.rename(backup / path.name)
        print(f"Old keys moved to {backup}")

    _, msk = authority.load_or_create(data_dir)
    print(f"New keys created in {data_dir}")

    for user in db.list_users():
        if user["secret_key"]:
            attributes = json.loads(user["attributes"])
            db.set_user_key(user["id"], attributes, cpabe.keygen(msk, attributes).to_dict())
            print(f"  new key for {user['username']}: {', '.join(attributes)}")


def main():
    db = Database(config.db_settings())
    print(__doc__)
    print(f"Manuscripts that will no longer open: {len(db.list_manuscripts())}")
    if input("Type ROTATE to continue: ").strip() != "ROTATE":
        sys.exit("Nothing changed.")
    rotate(db, DEFAULT_DATA_DIR)
    print("Done. Start the backend again.")


if __name__ == "__main__":
    main()
