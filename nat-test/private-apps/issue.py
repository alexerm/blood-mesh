"""Use the CI issuer offline, replacing only the external identity provider."""

import base64
import hashlib
import json
from pathlib import Path
import shutil
import sys
import time
from unittest.mock import patch

sys.path.insert(0, "/opt/lib/blood-mesh")
import apps
import policies

home = Path("/w")
name, peer = sys.argv[1:]


def publish():
    tmp = home / "server/new.map"
    shutil.copyfile(home / "admin/network.map", tmp)
    tmp.replace(home / "server/network.map")


store = policies.Store(home, Path("/mesh"), publish)
if name == "release":
    store.release(
        "build", hashlib.sha256((home / peer / "ticket").read_bytes()).hexdigest()
    )
    identity = apps.read(home / peer / "apps.json")["Peer"]
    with store.db() as db:
        assert not db.execute(
            "SELECT 1 FROM app_jobs WHERE peer=?", (identity,)
        ).fetchone()
        assert db.execute(
            "SELECT 1 FROM app_used_keys WHERE peer=?", (identity,)
        ).fetchone()
    sys.exit(0)
claims = dict(subject="workflow", jti=name, expires=int(time.time()) + 240)
with patch.object(store, "verify", return_value=claims):
    record = json.loads(store.join("build", "offline-test", peer))
apps.write_record(home / name / "apps.json", record)
with (home / name / "ticket").open("xb") as ticket:
    (home / name / "ticket").chmod(0o600)
    ticket.write(base64.b64decode(record["ticket"]))
