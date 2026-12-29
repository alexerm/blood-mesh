"""Signed private application offers, worker profiles and gateway leases."""

import argparse
import base64
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import tempfile
import time

import policies
import transport


def encode(value):
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), allow_nan=False
    ).encode()


def read(path):
    return json.loads(path.read_bytes(), object_pairs_hook=transport._unique)


def gateway_request(core, directory, token, services=None):
    body = dict(
        app="refresh" if services is None else "pair",
        token=token,
        nonce=secrets.token_hex(32),
        issued=int(time.time()),
    )
    if services is not None:
        body["consent"] = policies.digest(encode(services).decode())
    with tempfile.TemporaryDirectory(dir=directory) as tmp:
        path = Path(tmp) / "challenge"
        transport._write(path, encode(body))
        subprocess.run([core, "app-prove", directory, path], check=True, timeout=15)
        body["proof"] = base64.b64encode(
            path.with_suffix(".proof").read_bytes()
        ).decode()
    return body


def validate(env, services):
    policies.label(env)
    if not isinstance(services, list) or not 1 <= len(services) <= 64:
        raise ValueError("supply 1-64 services")
    seen, hosts = set(), set()
    required = {
        "ID",
        "Host",
        "Environment",
        "Revision",
        "Port",
        "Resolver",
        "Networks",
        "Aliases",
    }
    for service in services:
        if not isinstance(service, dict) or not required <= service.keys():
            raise ValueError("incomplete service")
        kind = service.get("Connector", "native")
        fields = required | {"Connector"}
        if kind in ("ssh", "ssh-ssm"):
            fields |= {"Address", "HostKey", "User"}
            if kind == "ssh-ssm":
                fields |= {"Region", "Target", "Profile"}
            if not all(
                isinstance(service.get(k), str) and service[k]
                for k in fields - required
            ):
                raise ValueError("missing SSH binding")
        if kind not in ("native", "ssh", "ssh-ssm") or service.keys() - fields:
            raise ValueError("unexpected connector settings")
        if any(
            service.get(field) != services[0].get(field)
            for field in (fields - required) | {"Revision", "Resolver"}
        ):
            raise ValueError("all services must share one gateway binding")
        if any(
            not isinstance(service[k], str)
            for k in required - {"Port", "Networks", "Aliases"}
        ):
            raise ValueError("invalid service fields")
        sid = policies.label(service["ID"])
        if (
            service["Environment"] != env
            or not service["Revision"]
            or sid in seen
            or service["Host"] in hosts
            or type(service["Port"]) is not int
            or not 1 <= service["Port"] <= 65535
        ):
            raise ValueError("invalid or duplicate service")
        seen.add(sid)
        hosts.add(service["Host"])
        if not isinstance(service["Aliases"], list) or not isinstance(
            service["Networks"], list
        ):
            raise ValueError("expected aliases and networks")
        for host in [service["Host"], *service["Aliases"]]:
            if (
                not isinstance(host, str)
                or "." not in host
                or len(host) > 253
                or not all(
                    re.fullmatch("[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
                    for label in host.split(".")
                )
                or host[-1].isdigit()
            ):
                raise ValueError("expected a canonical DNS name")
        resolver, sep, port = service["Resolver"].partition(":")
        ipaddress.IPv4Address(resolver)
        if sep and (not port.isdecimal() or not 1 <= int(port) <= 65535):
            raise ValueError("invalid resolver port")
        if not service["Networks"] or any(
            not isinstance(n, str) or not ipaddress.IPv4Network(n).prefixlen
            for n in service["Networks"]
        ):
            raise ValueError("supply restricted IPv4 networks")


class AccessDenied(ValueError):
    """The engine refused this worker's access to the listener."""


class Owner:
    def __init__(self, store):
        self.store = store

    def db(self):
        return self.store.db()

    def command(self, *args):
        result = subprocess.run(
            [self.store.core, *args], capture_output=True, timeout=15
        )
        if result.returncode:
            if args[0] == "app-access" and result.returncode > 0:
                raise AccessDenied("gateway listener access refused")
            raise ValueError("app policy, gateway identity or isolation check failed")
        return result.stdout.decode().strip()

    def sign(self, value):
        with tempfile.TemporaryDirectory(dir=self.store.root) as tmp:
            path = Path(tmp) / "record"
            path.write_bytes(encode(value))
            self.command("app-sign", self.store.admin, path)
            return dict(
                profile=base64.b64encode(path.read_bytes()).decode(),
                signature=base64.b64encode(
                    path.with_suffix(".sig").read_bytes()
                ).decode(),
            )

    def verify(self, record):
        with tempfile.TemporaryDirectory(dir=self.store.root) as tmp:
            path = Path(tmp) / "record"
            write_record(path, json.loads(record))
            self.command("app-verify", self.store.admin, path)
            return read(path)

    def gateway(self, name):
        peer, address = self.command(
            "app-gateway", self.store.admin, policies.label(name)
        ).split()
        return peer, address

    def setup(self, env, gateway, listener, services, classification, url):
        validate(env, services)
        networks = sorted({n for s in services for n in s["Networks"]})
        # Use the same private range parser as the gateway's final dial check.
        self.command(
            "app-check",
            ",".join(networks),
            str(ipaddress.IPv4Network(networks[0]).network_address),
        )
        if classification not in ("nonproduction", "production"):
            raise ValueError("explicit environment classification required")
        if not 1 <= listener <= 65535:
            raise ValueError("invalid listener")
        token = secrets.token_urlsafe(32)
        with policies.locked(self.store.home), self.db() as db:
            peer, address = self.gateway(gateway)
            offer = dict(
                Environment=env,
                Gateway=peer,
                Name=gateway,
                Address=address,
                Listener=listener,
                Services=services,
                Classification=classification,
                Setup=policies.digest(token),
                Deadline=int(time.time()) + 600,
            )
            if db.execute(
                "SELECT 1 FROM app_env WHERE env=? OR peer=?", (env, peer)
            ).fetchone():
                raise ValueError("retire the previous environment binding first")
            endpoint = transport.endpoint(self.store.home, url)
            db.execute(
                "INSERT INTO app_env VALUES(?,?,?,?,NULL)",
                (env, peer, encode(self.sign(offer)), offer["Setup"]),
            )
            self.store.event(db, "app.offered", env, gateway)
            return dict(**endpoint, token=token)

    def binding(self, row):
        offer = self.verify(row["offer"])
        if offer.get("Classification") not in ("production", "nonproduction"):
            raise ValueError(
                "legacy app offer: retire and pair with an explicit classification"
            )
        if (
            offer["Environment"] != row["env"]
            or offer["Gateway"] != row["peer"]
            or self.gateway(offer["Name"]) != (offer["Gateway"], offer["Address"])
        ):
            raise ValueError("gateway changed")
        return offer

    def approve(self, env, gateway):
        with policies.locked(self.store.home), self.db() as db:
            row = db.execute(
                "SELECT * FROM app_env WHERE env=? AND setup IS NOT NULL", (env,)
            ).fetchone()
            if not row:
                raise ValueError("expected an unpaired environment")
            offer = self.binding(row)
            if offer["Name"] != gateway or offer["Classification"] != "production":
                raise ValueError("production binding mismatch")
            self.record_check(db, offer, "", {})
            self.store.event(db, "app.production-approved", env, gateway)

    def record_check(self, db, offer, service, evidence):
        check = dict(
            Binding=offer["Setup"],
            Gateway=offer["Gateway"],
            Environment=offer["Environment"],
            Classification=offer["Classification"],
            Service=service,
            Evidence=evidence,
            At=int(time.time()),
        )
        db.execute(
            "INSERT OR REPLACE INTO app_checks VALUES(?,?,?)",
            (offer["Environment"], service, encode(self.sign(check))),
        )
        return check

    def checked(self, db, offer, service):
        row = db.execute(
            "SELECT record FROM app_checks WHERE env=? AND service=?",
            (offer["Environment"], service),
        ).fetchone()
        if not row:
            return False
        check = self.verify(row["record"])
        return (
            check["Binding"] == offer["Setup"]
            and check["Service"] == service
            and check["Gateway"] == offer["Gateway"]
            and check["Classification"] == offer["Classification"]
            and check["Environment"] == offer["Environment"]
        )

    def confirm(self, env, allow, deny, denied_device):
        with policies.locked(self.store.home), self.db() as db:
            row = db.execute(
                "SELECT * FROM app_env WHERE env=? AND refresh IS NOT NULL", (env,)
            ).fetchone()
            if not row:
                raise ValueError("expected a paired gateway")
            offer = self.binding(row)
            snapshot = self.snapshot(db, offer)
            now = int(time.time())
            receipts = {}
            with tempfile.TemporaryDirectory(dir=self.store.root) as tmp:
                for result, source in (("allowed", allow), ("denied", deny)):
                    path = Path(tmp) / result
                    path.write_bytes(source.read_bytes())
                    path.with_suffix(".proof").write_bytes(
                        Path(str(source) + ".proof").read_bytes()
                    )
                    self.command("app-proof", offer["Gateway"], path)
                    obs = read(path)
                    if (
                        obs.get("Gateway") != offer["Gateway"]
                        or obs.get("Environment") != env
                        or obs.get("Result") != result
                        or type(obs.get("Issued")) is not int
                        or not now - 120 < obs["Issued"] <= now + 2
                        or type(obs.get("Generation")) is not int
                        or not 0 < obs["Generation"] < snapshot["Generation"]
                        or not re.fullmatch("[a-f0-9]{64}", obs.get("Peer", ""))
                    ):
                        raise ValueError("invalid or stale observation")
                    receipts[result] = obs
            yes, no = receipts["allowed"], receipts["denied"]
            grant = next(
                (g for g in snapshot["Grants"] if g["ID"] == yes.get("Grant")), None
            )
            if (
                not grant
                or grant["Peer"] != yes["Peer"]
                or yes["Peer"] == no["Peer"]
                or self.access(offer, policies.label(denied_device)) != no["Peer"]
                or any(
                    o.get("Service") != grant["Service"]
                    or o.get("Revision") != grant["Revision"]
                    or o.get("Grant") != grant["ID"]
                    or o["Issued"] < grant["Start"]
                    for o in receipts.values()
                )
                or any(
                    g["Peer"] == no["Peer"] and g["Service"] == grant["Service"]
                    for g in snapshot["Grants"]
                )
            ):
                raise ValueError("expected an active grant and a separate denied peer")
            self.store.event(db, "app.verified", env, grant["Service"])
            return self.record_check(db, offer, grant["Service"], receipts)

    def authenticate(self, db, row, request):
        body = dict(request)
        proof = body.pop("proof", None)
        issued, nonce = body.get("issued"), body.get("nonce")
        now = int(time.time())
        if (
            type(issued) is not int
            or not now - 30 < issued <= now + 2
            or not isinstance(nonce, str)
            or not re.fullmatch("[a-f0-9]{64}", nonce)
            or not isinstance(proof, str)
            or not proof.isascii()
        ):
            raise ValueError("invalid gateway challenge")
        with tempfile.TemporaryDirectory(dir=self.store.root) as tmp:
            path = Path(tmp) / "challenge"
            transport._write(path, encode(body))
            transport._write(
                path.with_suffix(".proof"), base64.b64decode(proof, validate=True)
            )
            self.command("app-proof", row["peer"], path)
        db.execute("DELETE FROM replays WHERE expires<=?", (now,))
        if not db.execute(
            "INSERT OR IGNORE INTO replays VALUES(?,?)", ("app:" + nonce, issued + 30)
        ).rowcount:
            raise ValueError("gateway challenge already used")

    def exchange(self, body):
        if not isinstance(body.get("token"), str):
            raise ValueError("invalid gateway credential")
        key = policies.digest(body["token"])
        with policies.locked(self.store.home), self.db() as db:
            if body["app"] == "pair":
                row = db.execute(
                    "SELECT * FROM app_env WHERE setup=?", (key,)
                ).fetchone()
                if row:
                    self.authenticate(db, row, body)
                    offer = self.binding(row)
                    if (
                        offer["Setup"] == key
                        and (
                            offer["Classification"] == "nonproduction"
                            or self.checked(db, offer, "")
                        )
                        and time.time() < offer["Deadline"]
                        and policies.digest(encode(offer["Services"]).decode())
                        == body.get("consent")
                    ):
                        token = secrets.token_urlsafe(32)
                        db.execute(
                            "UPDATE app_env SET setup=NULL, refresh=? WHERE env=?",
                            (policies.digest(token), row["env"]),
                        )
                        self.store.event(db, "app.paired", row["env"], offer["Name"])
                        return encode(dict(token=token))
            elif body["app"] == "refresh":
                row = db.execute(
                    "SELECT * FROM app_env WHERE refresh=?", (key,)
                ).fetchone()
                if row:
                    self.authenticate(db, row, body)
                    return encode(self.sign(self.snapshot(db, self.binding(row))))
        raise ValueError("invalid gateway credential or consent")

    def access(self, offer, worker):
        peer, gateway, addr = self.command(
            "app-access",
            self.store.admin,
            worker,
            offer["Name"],
            str(offer["Listener"]),
        ).split()
        if gateway != offer["Gateway"] or addr != offer["Address"]:
            raise ValueError("gateway identity changed")
        return peer

    def grant(self, env, service, subject, port, ttl, *, preview=False, probe=False):
        policies.label(subject)
        with policies.locked(self.store.home), self.db() as db:
            row = db.execute(
                "SELECT * FROM app_env WHERE env=? AND refresh IS NOT NULL", (env,)
            ).fetchone()
            if not row:
                raise ValueError("pair this environment first")
            offer = self.binding(row)
            selected = next(
                (
                    s
                    for s in offer["Services"]
                    if s["ID"] == service and s["Port"] == port
                ),
                None,
            )
            if not selected:
                raise ValueError("service or port outside consent")
            if probe and not 0 < ttl <= 300:
                raise ValueError("use a probe lifetime up to five minutes")
            if offer["Classification"] == "production" and (
                not self.checked(db, offer, "")
                or not (preview or probe or self.checked(db, offer, service))
            ):
                raise ValueError(
                    "production requires approval and live probes before regular grants"
                )
            if db.execute(
                "SELECT 1 FROM policies WHERE name=? AND closed=0", (subject,)
            ).fetchone():
                rule = self.store.rule(subject)
                if (
                    rule.get("kind") != "ci"
                    or rule["access"] != f"{offer['Name']}:tcp/{offer['Listener']}"
                    or not self.store.native(
                        "policy-check",
                        self.store.admin,
                        rule["segment"],
                        rule["access"],
                    )
                    or self.store.target(subject)
                ):
                    raise ValueError("expected a dedicated CI policy for this listener")
                if probe:
                    raise ValueError("use an enrolled device for a probe")
                peer = None
            else:
                peer = self.access(offer, subject)
                if peer == "ticket":
                    raise ValueError("use an authenticated CI policy")
            if preview:
                return dict(
                    Subject=subject,
                    Environment=env,
                    Service=service,
                    Host=selected["Host"],
                    Port=port,
                    LifetimeSeconds=ttl,
                    Gateway=offer["Name"],
                    Listener=offer["Listener"],
                    Connector=selected.get("Connector", "native"),
                    Isolation="mesh rules verified",
                    ExternalAccess="unverified",
                )
            now = int(time.time())
            grant = dict(
                ID=secrets.token_hex(16),
                Peer=peer,
                Service=service,
                Environment=env,
                Revision=selected["Revision"],
                Port=port,
                Start=now,
                Expiry=now + ttl,
                Subject=subject,
                Binding=offer["Setup"],
            )
            db.execute(
                "INSERT OR REPLACE INTO app_grants VALUES(?,?,?,?)",
                (env, service, subject, encode(self.sign(grant))),
            )
            # Keep denial scopes through retirement, scoped to this device key
            # or to the CI policy across its short-lived worker identities.
            db.executemany(
                "INSERT OR IGNORE INTO app_protected VALUES(?,?,?)",
                [
                    (subject, peer or "ci", name)
                    for s in offer["Services"]
                    for name in (s["Host"], *s["Aliases"])
                ],
            )
            self.store.event(db, "app.granted", env, subject)
            return grant

    def revoke(self, env, service, subject):
        with policies.locked(self.store.home), self.db() as db:
            if not db.execute(
                "DELETE FROM app_grants WHERE env=? AND service=? AND subject=?",
                (env, service, subject),
            ).rowcount:
                raise ValueError("unknown grant")
            self.store.event(db, "app.revoked", env, subject)

    def retire(self, env):
        with policies.locked(self.store.home), self.db() as db:
            if not db.execute("DELETE FROM app_env WHERE env=?", (env,)).rowcount:
                raise ValueError("unknown environment")
            db.execute("DELETE FROM app_grants WHERE env=?", (env,))
            db.execute("DELETE FROM app_checks WHERE env=?", (env,))
            self.store.event(db, "app.retired", env)

    def grants(self, db, offer):
        rows = db.execute(
            "SELECT * FROM app_grants WHERE env=?", (offer["Environment"],)
        )
        for row in rows:
            grant = self.verify(row["record"])
            if (
                grant["Binding"] != offer["Setup"]
                or grant["Subject"] != row["subject"]
                or grant["Environment"] != row["env"]
                or grant["Service"] != row["service"]
            ):
                raise ValueError("grant and environment disagree")
            if grant["Start"] <= time.time() < grant["Expiry"]:
                yield grant

    def snapshot(self, db, offer):
        grants = []
        for grant in self.grants(db, offer):
            subject = grant.pop("Subject")
            grant.pop("Binding")
            if grant["Peer"] is not None:
                try:
                    if self.access(offer, subject) == grant["Peer"]:
                        grants.append(grant)
                except AccessDenied:
                    continue
                continue
            rows = db.execute(
                """SELECT a.record,j.name FROM app_jobs a JOIN jobs j ON a.name=j.name
                JOIN policies p ON p.name=j.policy WHERE p.closed=0 AND j.state='issued'
                AND j.policy=? AND j.deadline>?""",
                (subject, time.time()),
            )
            for row in rows:
                job = self.verify(row["record"])
                if (
                    job["Name"] != row["name"]
                    or job["Subject"] != subject
                    or grant["ID"] not in job["Grants"]
                    or job["Expiry"] <= time.time()
                ):
                    continue
                try:
                    if self.access(offer, row["name"]) != "ticket":
                        continue
                except AccessDenied:
                    continue
                grants.append(
                    dict(
                        grant,
                        ID=job["Grants"][grant["ID"]],
                        Peer=job["Peer"],
                        Expiry=min(job["Expiry"], grant["Expiry"]),
                    )
                )
        generation = db.execute(
            "UPDATE app_clock SET generation=generation+1 RETURNING generation"
        ).fetchone()[0]
        return dict(
            Generation=generation,
            Issued=int(time.time()),
            Gateway=offer["Gateway"],
            Services=offer["Services"],
            Grants=grants,
        )

    def profile(self, db, subject, job=None):
        entries, protected, active = [], set(), set()
        gateway = None
        peer = job["Peer"] if job else None
        for row in db.execute(
            "SELECT * FROM app_env WHERE refresh IS NOT NULL AND env IN (SELECT env FROM app_grants WHERE subject=?)",
            (subject,),
        ):
            offer = self.binding(row)
            for grant in self.grants(db, offer):
                if grant["Subject"] != subject or (grant["Peer"] is None) != bool(job):
                    continue
                if gateway is not None and gateway != offer["Gateway"]:
                    raise ValueError("use a separate worker profile for each gateway")
                gateway = offer["Gateway"]
                actual = self.access(offer, job["Name"] if job else subject)
                if actual != ("ticket" if job else grant["Peer"]):
                    raise ValueError("worker identity changed")
                if not job:
                    peer = actual
                selected = next(
                    s for s in offer["Services"] if s["ID"] == grant["Service"]
                )
                if selected["Host"] in active:
                    raise ValueError(
                        "choose a separate profile for overlapping hostnames"
                    )
                active.add(selected["Host"])
                for service in offer["Services"]:
                    protected.add(service["Host"])
                    protected.update(service["Aliases"])
                gid, expiry = grant["ID"], grant["Expiry"]
                if job:
                    gid = secrets.token_hex(16)
                    job["Grants"][grant["ID"]] = gid
                    expiry = min(expiry, job["Expiry"])
                entries.append(
                    dict(
                        Host=selected["Host"],
                        Port=grant["Port"],
                        Gateway=offer["Address"],
                        Listener=offer["Listener"],
                        Service=grant["Service"],
                        Grant=gid,
                        Expiry=expiry,
                    )
                )
        if not entries:
            raise ValueError("no active application grants")
        protected.update(
            row["host"]
            for row in db.execute(
                "SELECT host FROM app_protected WHERE subject=? AND identity=?",
                (subject, "ci" if job else peer),
            )
        )
        return self.sign(
            dict(
                Subject=subject,
                Peer=peer,
                GatewayID=gateway,
                Protected=sorted(protected),
                Apps=entries,
            )
        )

    def deny_profile(self, db, name, source, service=None):
        if "/" in source or source.endswith(".json"):
            record = dict(
                profile=base64.b64encode(Path(source).read_bytes()).decode(),
                signature=base64.b64encode(Path(source + ".sig").read_bytes()).decode(),
            )
        else:
            record = self.profile(db, source)
        view = self.verify(encode(record))
        routes = [r for r in view["Apps"] if service is None or r["Service"] == service]
        if len(routes) != 1:
            raise ValueError("select exactly one source app with --service")
        route = routes[0]
        row = db.execute(
            "SELECT * FROM app_env WHERE peer=?", (view["GatewayID"],)
        ).fetchone()
        if not row:
            raise ValueError("unknown gateway")
        offer = self.binding(row)
        if not any(
            g["Peer"] == view["Peer"]
            and g["ID"] == route["Grant"]
            and g["Service"] == route["Service"]
            for g in self.snapshot(db, offer)["Grants"]
        ):
            raise ValueError("expected an active source grant")
        peer = self.access(offer, name)
        if peer in ("ticket", view["Peer"]) or any(
            g["Peer"] == peer and g["Service"] == route["Service"]
            for g in self.grants(db, offer)
        ):
            raise ValueError("use a separate device without this grant")
        route["Expiry"] = min(route["Expiry"], int(time.time()) + 120)
        protected = {route["Host"]}
        protected.update(
            r["host"]
            for r in db.execute(
                "SELECT host FROM app_protected WHERE subject=? AND identity=?",
                (name, peer),
            )
        )
        return self.sign(
            dict(
                Subject=name,
                Peer=peer,
                GatewayID=offer["Gateway"],
                Protected=sorted(protected),
                Apps=[route],
            )
        )

    def job(self, db, subject, name, peer, expiry, ticket):
        if not re.fullmatch("[a-f0-9]{64}", peer) or expiry <= time.time():
            raise ValueError("invalid job key or expiry")
        job = dict(Name=name, Subject=subject, Peer=peer, Expiry=expiry, Grants={})
        record = self.profile(db, subject, job)
        if (
            db.execute("SELECT 1 FROM app_used_keys WHERE peer=?", (peer,)).fetchone()
            or not db.execute(
                "INSERT OR IGNORE INTO app_jobs VALUES(?,?,?)",
                (name, peer, encode(self.sign(job))),
            ).rowcount
        ):
            raise ValueError("worker key already used")
        return encode(dict(ticket=base64.b64encode(ticket).decode(), **record))


def write_record(path, record):
    transport._write(
        Path(str(path) + ".sig"), base64.b64decode(record["signature"], validate=True)
    )
    transport._write(path, base64.b64decode(record["profile"], validate=True))


def main(argv):
    parser = argparse.ArgumentParser(prog="mesh app")
    sub = parser.add_subparsers(dest="action", required=True)
    setup = sub.add_parser("setup")
    setup.add_argument("environment")
    setup.add_argument("--gateway", required=True)
    setup.add_argument("--listener", type=int, required=True)
    setup.add_argument("--services", type=Path, required=True)
    setup.add_argument("--output", type=Path, required=True)
    setup.add_argument(
        "--classification", choices=("production", "nonproduction"), required=True
    )
    approval = sub.add_parser("approve-production")
    approval.add_argument("environment")
    approval.add_argument("--gateway", required=True)
    verify = sub.add_parser("verify")
    verify.add_argument("environment")
    verify.add_argument("--allow", type=Path, required=True)
    verify.add_argument("--deny", type=Path, required=True)
    verify.add_argument("--denied-device", required=True)
    setup.add_argument("--url")
    sub.add_parser("retire").add_argument("environment")
    pair = sub.add_parser("pair")
    pair.add_argument("invite", type=Path)
    pair.add_argument("--services", type=Path, required=True)
    refresh = sub.add_parser("refresh")
    refresh.add_argument("--once", action="store_true")
    for cmd in (pair, refresh):
        cmd.add_argument("--dir", type=Path, required=True)
    for op in ("grant", "revoke"):
        cmd = sub.add_parser(op)
        cmd.add_argument("service")
        cmd.add_argument("--environment", required=True)
        cmd.add_argument("--to", required=True)
        cmd.add_argument("--port", type=int, required=op == "grant")
        if op == "grant":
            cmd.add_argument("--ttl", required=True)
            cmd.add_argument("--probe", action="store_true")
            cmd.add_argument(
                "--preview",
                action="store_true",
                help="check effective access without issuing a grant",
            )
    profile = sub.add_parser("profile")
    profile.add_argument("name")
    profile.add_argument("--deny-probe-from")
    profile.add_argument("--service")
    profile.add_argument("--output", type=Path, required=True)
    args = parser.parse_args(argv)
    home = Path(os.environ.get("MESH_HOME", Path.home() / ".config/blood-mesh"))
    core = Path(
        os.environ.get("MESH_BIN", Path(__file__).resolve().with_name("mesh-core"))
    )
    if args.action == "pair":
        invite = read(args.invite)
        services = read(args.services)
        print(json.dumps(services, indent=2))
        reply = json.loads(
            transport.post(
                invite,
                gateway_request(core, args.dir, invite["token"], services),
            )
        )
        transport._write(args.dir / "consent.json", encode(services))
        transport._write(
            args.dir / "app-credential", encode(dict(invite, token=reply["token"]))
        )
        return
    if args.action == "refresh":
        invite = read(args.dir / "app-credential")
        while True:
            try:
                record = json.loads(
                    transport.post(
                        invite, gateway_request(core, args.dir, invite["token"])
                    )
                )
                with tempfile.TemporaryDirectory(dir=args.dir) as tmp:
                    path = Path(tmp) / "snapshot"
                    write_record(path, record)
                    subprocess.run(
                        [core, "app-verify", args.dir, path], check=True, timeout=15
                    )
                    if read(path)["Services"] != read(args.dir / "consent.json"):
                        raise ValueError("gateway consent changed")
                    write_record(args.dir / "gateway.json", record)
            except (OSError, ValueError, subprocess.SubprocessError):
                if args.once:
                    raise
                print("Gateway refresh failed. Retrying in 10 seconds.", flush=True)
            if args.once:
                return
            time.sleep(10)
    owner = Owner(policies.Store(home, core, lambda: None))
    if args.action == "setup":
        if args.output.exists() or args.output.is_symlink():
            raise ValueError("choose a fresh invitation path")
        services = read(args.services)
        print(json.dumps(services, indent=2))
        invite = owner.setup(
            args.environment,
            args.gateway,
            args.listener,
            services,
            args.classification,
            args.url,
        )
        transport._write(args.output, encode(invite))
    elif args.action == "approve-production":
        owner.approve(args.environment, args.gateway)
    elif args.action == "verify":
        print(
            json.dumps(
                owner.confirm(
                    args.environment, args.allow, args.deny, args.denied_device
                )
            )
        )
    elif args.action == "retire":
        owner.retire(args.environment)
    elif args.action == "grant":
        grant = owner.grant(
            args.environment,
            args.service,
            args.to,
            args.port,
            policies.duration(args.ttl),
            preview=args.preview,
            probe=args.probe,
        )
        print(json.dumps(grant))
    elif args.action == "revoke":
        owner.revoke(args.environment, args.service, args.to)
    elif args.action == "profile":
        with policies.locked(home), owner.db() as db:
            record = (
                owner.deny_profile(db, args.name, args.deny_probe_from, args.service)
                if args.deny_probe_from
                else owner.profile(db, args.name)
            )
            write_record(args.output, record)
