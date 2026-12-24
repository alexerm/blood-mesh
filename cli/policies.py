"""Owner-side enrollment. Keep one durable claim per credential and public key."""

import base64
import contextlib
import fcntl
import hashlib
import json
from pathlib import Path
import secrets
import sqlite3
import subprocess as sp
import tempfile
import threading
import time
from urllib.parse import urlsplit

import transport


def options(parser):
    parser.add_argument("--count", type=int, help="maximum approved devices")
    parser.add_argument("--expires", default="24h", help="time to claim, e.g. 24h")
    parser.add_argument(
        "--membership", default="permanent", help="permanent or time after approval"
    )
    parser.add_argument("--url", help="reachable HTTPS enrollment service URL")
    parser.add_argument("--qr", action="store_true", help="also render private Android QR images")
    parser.add_argument("--issuer")
    parser.add_argument("--audience")
    selector = parser.add_mutually_exclusive_group()
    for arg in ("domain", "subject", "repository"):
        selector.add_argument("--" + arg)
    parser.add_argument("--ref")


def duration(value):
    units = {"s": 1, "m": 60, "h": 3600, "d": 86400}
    if not value.isascii() or not value[:-1].isdecimal() or value[-1] not in units:
        raise ValueError("duration must use s, m, h or d")
    seconds = int(value[:-1]) * units[value[-1]]
    if not 1 <= seconds <= 3650 * 86400:
        raise ValueError("duration must be positive and at most 3650 days")
    return seconds


def label(name):
    if not (
        1 <= len(name) <= 48
        and name.isascii()
        and name.replace("-", "").isalnum()
        and name[0].isalnum()
        and name.lower() not in ("all", "server", "network")
    ):
        raise ValueError("choose 1-48 letters, digits or hyphens, starting with a letter or digit")
    return name


def digest(value):
    return hashlib.sha256(value.encode()).hexdigest()


def selector(args):
    fields = ("issuer", "audience", "domain", "subject", "repository", "ref")
    cfg = {key: getattr(args, key) for key in fields if getattr(args, key)}
    if not cfg:
        return None
    if not args.issuer or not args.audience or not (args.domain or args.subject or args.repository):
        raise ValueError("supply issuer, audience and a domain, subject or repository")
    url = urlsplit(args.issuer)
    if url.scheme != "https" or not url.hostname or url.username or url.query or url.fragment:
        raise ValueError("use a trusted HTTPS issuer")
    if bool(args.repository) != bool(args.ref) or (
        args.repository and args.issuer != "https://token.actions.githubusercontent.com"
    ):
        raise ValueError("repository and ref require the GitHub Actions issuer")
    return cfg


@contextlib.contextmanager
def locked(home):
    with (home / ".enrollment-lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        yield


def profile(core, admin, name, server):
    signed = (admin / "network.map").read_bytes()
    if signed.startswith(b"BMDIR5!!"):
        sp.run([core, "export", admin, name], check=True, stdout=sp.DEVNULL)
        signed = (admin / (name + ".map")).read_bytes()
    return json.dumps(
        dict(
            version=1,
            server=server,
            admin=base64.b64encode((admin / "admin.pub").read_bytes()).decode(),
            map=base64.b64encode(signed).decode(),
        ),
        separators=(",", ":"),
    ).encode()


class Store:
    def __init__(self, home, core, publish):
        self.home, self.core, self.publish = home, core, publish
        self.admin = home / "admin"
        self.root = home / "policies"
        if not (self.admin / "admin.key").is_file():
            raise ValueError("run mesh setup on the owner first")
        self.root.mkdir(mode=0o700, exist_ok=True)
        with self.db() as db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS events(id INTEGER PRIMARY KEY, at INTEGER,
                    event TEXT, policy TEXT, device TEXT, actor TEXT);
                CREATE TABLE IF NOT EXISTS policies(name TEXT PRIMARY KEY COLLATE NOCASE,
                    closed INTEGER DEFAULT 0);
                CREATE TABLE IF NOT EXISTS tokens(hash TEXT PRIMARY KEY, policy TEXT, slot INTEGER);
                CREATE TABLE IF NOT EXISTS claims(policy TEXT, slot INTEGER, holder TEXT, card TEXT UNIQUE,
                    name TEXT UNIQUE COLLATE NOCASE, claimed INTEGER, deadline INTEGER,
                    state TEXT, PRIMARY KEY(policy,slot), UNIQUE(policy,holder));
            """)

    @contextlib.contextmanager
    def db(self):
        with contextlib.closing(sqlite3.connect(self.root / "ledger.sqlite")) as db:
            db.row_factory = sqlite3.Row
            with db:
                yield db

    def event(self, db, event, policy=None, name=None, actor="owner"):
        db.execute(
            "INSERT INTO events(at,event,policy,device,actor) VALUES(?,?,?,?,?)",
            (int(time.time()), event, policy, name, actor),
        )

    def history(self, limit):
        if not 1 <= limit <= 100000:
            raise ValueError("limit must be between 1 and 100000")
        with self.db() as db:
            return [
                dict(row)
                for row in db.execute(
                    "SELECT id,datetime(at,'unixepoch') || 'Z' AS time,event,policy,device,actor FROM events ORDER BY id DESC LIMIT ?",
                    (limit,),
                )
            ]

    def removed(self, name):
        with self.db() as db:
            row = db.execute("SELECT policy FROM claims WHERE name=?", (name,)).fetchone()
            db.execute("UPDATE claims SET state='revoked' WHERE name=?", (name,))
            self.event(db, "device.revoked", row["policy"] if row else None, name)

    def native(self, *args):
        return (
            sp.run([self.core, *args], stdout=sp.DEVNULL, stderr=sp.DEVNULL, timeout=15).returncode
            == 0
        )

    def issue(self, args):
        name = label(args.name or args.segment)
        segment = label(args.segment)
        count = args.count if args.count is not None else 1
        if not 1 <= count <= 10000:
            raise ValueError("count must be 1-10000")
        ttl = duration(args.expires)
        lifetime = None if args.membership == "permanent" else duration(args.membership)
        oidc = selector(args)
        if oidc and args.qr:
            raise ValueError("use a managed invitation with an OIDC identity token")
        out = args.output or self.home / "invitations" / name
        if out.exists() or out.is_symlink():
            raise ValueError(f"choose a new output directory: {out}")
        path = self.root / (name + ".json")
        with locked(self.home), self.db() as db:
            if (
                path.exists()
                or db.execute("SELECT 1 FROM policies WHERE name=?", (name,)).fetchone()
            ):
                raise ValueError("choose a new policy name")
            config = transport.endpoint(self.home, args.url)
            server = (self.home / "endpoint").read_text().strip()
            tokens = [] if oidc else [secrets.token_urlsafe(32) for _ in range(count)]
            hashes = [digest(t) for t in tokens]
            rule = dict(
                name=name,
                segment=segment,
                count=count,
                expires=int(time.time()) + ttl,
                lifetime=lifetime,
                oidc=oidc,
                hashes=hashes,
                server=server,
                **config,
            )
            out.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            with tempfile.TemporaryDirectory(dir=out.parent) as tmp:
                batch = Path(tmp) / "batch"
                batch.mkdir(mode=0o700)
                (batch / ".gitignore").write_text("*\n")
                for i, token in enumerate(tokens or [None], 1):
                    payload = dict(config, token=token) if token else dict(config, policy=name)
                    filename = name if oidc or count == 1 else f"{name}-{i:03}"
                    with (batch / (filename + ".enroll")).open("x") as f:
                        f.write(transport.invitation(payload) + "\n")
                if args.qr:
                    sp.run(
                        ["uv", "run", self.core.parent / "invite.py", "--batch", batch], check=True
                    )
                path.write_text(json.dumps(rule, sort_keys=True))
                if not self.native("policy-sign", self.admin, path):
                    path.unlink()
                    raise ValueError("could not sign enrollment policy")
                db.execute("INSERT INTO policies(name) VALUES(?)", (name,))
                db.executemany(
                    "INSERT INTO tokens VALUES(?,?,?)",
                    [(h, name, i) for i, h in enumerate(hashes, 1)],
                )
                self.event(db, "policy.created", name)
                batch.rename(out)
        print(
            f"{name}: up to {count} devices in {segment}, claim within {args.expires}, membership {args.membership}."
        )
        print(f"Private invitations: {out}")
        print(f"Enrollment endpoint: {config['url']}")
        print("Keep mesh enrollment serve running while enrolling and for scheduled removals.")
        if lifetime:
            print("Expiry requires the owner service to publish a revocation. Keep it online.")
        if urlsplit(config["url"]).hostname in ("localhost", "127.0.0.1", "::1"):
            print(
                "Loopback only. For remote devices set --url to a reachable HTTPS address when issuing a policy."
            )
        else:
            print(
                "Use mesh enrollment serve --bind ADDRESS with the owner interface IP accepting connections."
            )

    def rule(self, name):
        path = self.root / (label(name) + ".json")
        if not self.native("policy-verify", self.admin, path):
            raise ValueError("invalid policy signature")
        rule = json.loads(path.read_bytes())
        if rule["name"] != name:
            raise ValueError("invalid policy name")
        return rule

    def close(self, name):
        with locked(self.home), self.db() as db:
            if not db.execute("UPDATE policies SET closed=1 WHERE name=?", (name,)).rowcount:
                raise ValueError("unknown policy")
            self.event(db, "policy.closed", name)

    def status(self, details=False):
        result = []
        with self.db() as db:
            for row in db.execute("SELECT * FROM policies ORDER BY name"):
                rule = self.rule(row["name"])
                devices = [
                    dict(d)
                    for d in db.execute(
                        "SELECT name,claimed,deadline,state FROM claims WHERE policy=? ORDER BY slot",
                        (row["name"],),
                    )
                ]
                info = {k: rule[k] for k in ("name", "segment", "count", "expires", "lifetime")}
                info.update(
                    used=len(devices),
                    closed=bool(row["closed"]),
                    expired=time.time() >= rule["expires"],
                )
                if details:
                    info["devices"] = devices
                result.append(info)
        return result

    def authenticate(self, body):
        denied = ValueError("Invalid or already used invitation")
        if set(body) == {"token", "card"} and isinstance(body["token"], str):
            key = digest(body["token"])
            with self.db() as db:
                row = db.execute("SELECT * FROM tokens WHERE hash=?", (key,)).fetchone()
            if not row:
                raise denied
            rule = self.rule(row["policy"])
            slot = row["slot"]
            if rule["oidc"] or not 1 <= slot <= rule["count"] or rule["hashes"][slot - 1] != key:
                raise denied
            return rule, slot, key
        if set(body) != {"policy", "identity", "card"} or not all(
            isinstance(v, str) for v in body.values()
        ):
            raise denied
        with self.db() as db:
            row = db.execute(
                "SELECT name FROM policies WHERE name=? AND closed=0", (body["policy"],)
            ).fetchone()
        if not row:
            raise denied
        rule = self.rule(row["name"])
        if not rule["oidc"] or time.time() >= rule["expires"]:
            raise denied
        request = dict(rule["oidc"], token=body["identity"])
        proc = sp.run(
            [self.core.parent / "mesh-verify-oidc"],
            input=json.dumps(request).encode(),
            capture_output=True,
            timeout=15,
        )
        if proc.returncode:
            raise denied
        subject = json.loads(proc.stdout)["subject"]
        return rule, None, digest(rule["oidc"]["issuer"] + "\0" + subject)

    def claim(self, body):
        try:
            return self._claim(body)
        except ValueError:
            with self.db() as db:
                self.event(db, "enrollment.denied", actor="client")
            raise

    def _claim(self, body):
        card = body.get("card")
        if (
            not isinstance(card, str)
            or len(card) != 128
            or any(c not in "0123456789abcdefABCDEF" for c in card)
        ):
            raise ValueError("Invalid public device identity")
        card = card.lower()
        rule, slot, holder = self.authenticate(body)
        policy = rule["name"]
        segment = rule["segment"]
        with locked(self.home), self.db() as db:
            now = int(time.time())
            state = db.execute("SELECT closed FROM policies WHERE name=?", (policy,)).fetchone()
            if not state or state["closed"] or now >= rule["expires"]:
                raise ValueError("Enrollment closed or expired")
            row = db.execute(
                "SELECT * FROM claims WHERE policy=? AND holder=?", (policy, holder)
            ).fetchone()
            if row:
                if (
                    row["card"] != card
                    or row["state"] not in ("reserved", "approved")
                    or (row["deadline"] and now >= row["deadline"])
                ):
                    raise ValueError("Invitation already used")
                name = row["name"]
            else:
                if slot is None:
                    slot = (
                        1
                        + db.execute(
                            "SELECT count(*) FROM claims WHERE policy=?", (policy,)
                        ).fetchone()[0]
                    )
                if slot > rule["count"]:
                    raise ValueError("Enrollment policy full")
                name = policy if rule["count"] == 1 else f"{policy}-{slot:03}"
                deadline = now + rule["lifetime"] if rule["lifetime"] else None
                try:
                    db.execute(
                        "INSERT INTO claims VALUES(?,?,?,?,?,?,?,?)",
                        (policy, slot, holder, card, name, now, deadline, "reserved"),
                    )
                    actor = "oidc:" + holder if rule["oidc"] else "invitation"
                    self.event(db, "device.reserved", policy, name, actor)
                    db.commit()
                except sqlite3.IntegrityError:
                    raise ValueError("Device or name already enrolled") from None
            # A reserved claim can recover a crash between signing the map and publishing it.
            # An approved device that disappears from the signed map must never be added again.
            if not self.native("policy-match", self.admin, name, card, segment):
                if row and row["state"] == "approved":
                    raise ValueError("Approval withdrawn or changed")
                if not self.native("add", self.admin, name, card, segment):
                    raise ValueError(
                        "Approval failed. Check the device name and segment on the owner."
                    )
            db.execute("UPDATE claims SET state='approved' WHERE name=?", (name,))
            db.commit()
            try:
                self.publish()
            except Exception:
                self.event(db, "publication.failed", policy, name, "service")
                db.commit()
                raise
            self.event(
                db, "profile.reissued" if row else "device.enrolled", policy, name, "service"
            )
            return profile(self.core, self.admin, name, rule["server"])

    def sweep(self):
        with locked(self.home), self.db() as db:
            rows = db.execute(
                """SELECT * FROM claims WHERE
                (deadline<=? AND state IN ('approved','reserved')) OR state='removing'""",
                (int(time.time()),),
            ).fetchall()
            if not rows:
                return
            for row in rows:
                name = row["name"]
                if not self.native("policy-expire", self.admin, name, row["card"]):
                    raise RuntimeError("could not revoke expired membership")
                db.execute("UPDATE claims SET state='removing' WHERE name=?", (name,))
            db.commit()
            self.publish()
            for row in rows:
                self.event(db, "membership.expired", row["policy"], row["name"], "service")
            db.execute("UPDATE claims SET state='expired' WHERE state='removing'")

    def serve(self, bind):
        def cleanup():
            while True:
                try:
                    self.sweep()
                except Exception:
                    print(
                        "Could not publish expiring memberships. Check the coordinator and signing key.",
                        flush=True,
                    )
                time.sleep(2)

        threading.Thread(target=cleanup, daemon=True).start()
        transport.serve(self.home, bind, self.claim)
