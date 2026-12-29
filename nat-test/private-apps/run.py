"""Use real signed maps and profiles on a disposable, offline Docker network."""

from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import subprocess
import sys
import threading
import time

mesh, helper, work = map(Path, sys.argv[1:])
assert all(p.is_absolute() for p in (mesh, helper, work))
assert mesh.is_file() and helper.is_file() and work.is_dir() and not any(work.iterdir())
assert os.getuid() == 1000, "use the Docker user with UID 1000"
work.chmod(0o700)
here = Path(__file__).resolve().parent
image = "bmt-apps"
prefix = f"bmt-app-{os.getpid()}"
private = "10.222.0.12"
control = "192.0.2.53"
tls = work / "tls"
containers = set()
stop = threading.Event()
lock = threading.Lock()
errors = []
peers = {"alpha": "first", "beta": "second"}
cli = here.parents[1] / "cli"


def docker(*args, check=True, timeout=30):
    p = subprocess.run(
        ["docker", *args], text=True, capture_output=True, timeout=timeout
    )
    if check and p.returncode:
        raise RuntimeError(f"docker {args[0]} failed: {p.stderr} {p.stdout}")
    return p


def spawn(name, *args, network=prefix, opts=()):
    containers.add(name)
    docker(
        "run",
        "-d",
        "--network",
        network,
        "--name",
        prefix + name,
        "-v",
        f"{here}:/probe:ro",
        *opts,
        image,
        *args,
    )


def execute(name, *args, **kwargs):
    return docker("exec", prefix + name, *args, **kwargs)


def admin(*args):
    return execute("owner", "/mesh", *args).stdout.strip()


def policy(*args):
    return execute("owner", "/opt/bin/mesh", "app", *args).stdout


def grant(env, name):
    policy(
        "grant",
        "app",
        "--environment",
        env,
        "--to",
        name,
        "--port",
        "443",
        "--ttl",
        "1h",
    )


def wait(label, condition, limit=25):
    until = time.monotonic() + limit
    while not condition():
        if errors:
            raise errors[0]
        if label in ("established idle and active streams", "stale policy cutoff"):
            result = execute("replacement", "cat", "/tmp/result", check=False).stdout
            if "Traceback" in result:
                raise RuntimeError(result)
        print("waiting for", label)
        if time.monotonic() >= until:
            raise TimeoutError(label)
        time.sleep(0.5)


def signed(name, filename, data):
    tmp = work / name / (filename + ".next")
    tmp.write_text(json.dumps(data))
    admin("app-sign", "/w/admin", f"/w/{name}/{tmp.name}")
    Path(str(tmp) + ".sig").replace(tmp.with_name(filename + ".sig"))
    tmp.replace(tmp.with_name(filename))


def service(env, name="app"):
    return dict(
        ID=name,
        Environment=env,
        Revision="1",
        Host=name + ".private.test",
        Resolver=private,
        Port=443,
        Aliases=[],
        Networks=[private + "/32"],
    )


def job(name):
    directory = work / name
    directory.mkdir(mode=0o700)
    spawn(
        name + "join",
        "sleep",
        "infinity",
        opts=(
            "--user",
            "1000:1000",
            "--cap-drop",
            "ALL",
            "-v",
            f"{directory}:/m",
            "-v",
            f"{mesh}:/mesh:ro",
        ),
    )

    def core(*args):
        return execute(name + "join", "/mesh", *args).stdout.strip()

    core("keygen", "/m")
    peer = core("app-id", "/m")
    execute("owner", "python3", "/probe/issue.py", name, peer)
    core("join", "/m", "192.0.2.10:51820", "/m/ticket", name)
    assert peer == core("app-id", "/m")
    assert peer == json.loads((directory / "apps.json").read_text())["Peer"]
    remove(name + "join")
    return peer


def publish():
    for env in peers:
        policy("refresh", "--dir", "/w/" + env, "--once")


def refresh():
    try:
        while not stop.wait(10):
            with lock:
                publish()
    except Exception as e:
        errors.append(e)


def app(name, *opts, network=prefix):
    spawn(
        name,
        "/rootless",
        "-mesh",
        "/mesh",
        "-dir",
        "/m",
        "-server",
        "192.0.2.10:51820",
        *opts,
        network=network,
        opts=(
            "--user",
            "1000:1000",
            "--cap-drop",
            "ALL",
            "--security-opt",
            "no-new-privileges",
            "-v",
            f"{work / name}:/m",
            "-v",
            f"{mesh}:/mesh:ro",
            "-v",
            f"{helper}:/rootless:ro",
            "-v",
            f"{tls}/ca.pem:/ca.pem:ro",
            "-v",
            f"{work}/resolv.conf:/etc/resolv.conf:ro",
            "-v",
            f"{work}/forbidden:/forbidden:ro",
            "-e",
            "PATH=/forbidden:/usr/bin:/bin",
        ),
    )


def gateway(env):
    app(
        env,
        "-gateway",
        "/m/gateway.json",
        "-consent",
        "/m/consent.json",
        "-listener",
        "8443",
        network="container:" + prefix + env + "net",
    )


def trust_browser(name):
    execute(
        name,
        "sh",
        "-ec",
        """
        mkdir -p "$HOME/.pki/nssdb" "$HOME/.local/share/pki/nssdb"
        for dir in "$HOME/.pki/nssdb" "$HOME/.local/share/pki/nssdb"; do
          certutil -N -d sql:"$dir" --empty-password
          certutil -A -d sql:"$dir" -n test -t 'C,,' -i /ca.pem
        done
        test "$(id -u)" = 1000
        grep -Eq '^CapEff:[[:space:]]+0+$' /proc/self/status
        ! env | grep '^AWS_'
    """,
    )


def managed(name, env):
    (work / name / "endpoint").write_text("192.0.2.10:51820\n")
    (work / name / "expect.json").write_text(json.dumps(dict(name=name, env=env)))
    spawn(
        name,
        "sleep",
        "infinity",
        opts=(
            "--user",
            "1000:1000",
            "--cap-drop",
            "ALL",
            "--security-opt",
            "no-new-privileges",
            "-v",
            f"{work / name}:/job/device",
            "-v",
            f"{mesh}:/opt/lib/blood-mesh/mesh-core:ro",
            "-v",
            f"{helper}:/opt/lib/blood-mesh/mesh-rootless:ro",
            "-v",
            f"{cli}:/opt/bin:ro",
            *(
                arg
                for path in cli.glob("*.py")
                for arg in ("-v", f"{path}:/opt/lib/blood-mesh/{path.name}:ro")
            ),
            "-v",
            f"{tls}/ca.pem:/ca.pem:ro",
            "-v",
            f"{work}/resolv.conf:/etc/resolv.conf:ro",
            "-e",
            "MESH_HOME=/job",
            "-e",
            "PATH=/opt/bin:/opt/probe/node_modules/.bin:/usr/bin:/bin",
            "-w",
            "/tmp/user",
        ),
    )
    trust_browser(name)
    execute(
        name, "sh", "-ec", "cp /probe/playwright.config.js /probe/private.spec.js ."
    )
    subject = json.loads((work / name / "apps.json").read_text())["Subject"]
    result = execute(
        name, "mesh", "run", "--as", subject, "--", "playwright", "test", timeout=55
    )
    assert "1 passed" in result.stdout, result.stdout
    print("verified managed Playwright", name, env)
    for backend in ("alpha", "beta"):
        logs = docker("logs", prefix + backend + "net").stdout
        assert (f"/managed-{name} " in logs) == (backend == env), logs
    denied = execute(
        name, "mesh", "explain", "https://prod.private.test/?token=redact", check=False
    )
    assert denied.returncode and "redact" not in denied.stdout + denied.stderr
    info = json.loads(denied.stdout)
    assert info["dns"] == "protected" and info["authorization"] == "unconfirmed"
    execute(name, "python3", "/probe/isolation.py", subject)


def worker(name, grant):
    if not (work / name / "apps.json").exists():
        probe = ["--deny-probe-from", f"/w/{grant}/apps.json"] if name != grant else []
        policy("profile", name, *probe, "--output", f"/w/{name}/apps.json")
    app(name, "-apps", "/m/apps.json", "-listen", "127.0.0.1:1080")
    trust_browser(name)


def curl(name, url, direct=False):
    proxy = [] if direct else ["--socks5-hostname", "127.0.0.1:1080"]
    return execute(
        name,
        "curl",
        "--max-time",
        "3",
        "-fsS",
        "--cacert",
        "/ca.pem",
        *proxy,
        url,
        check=False,
    )


def browser(name, env):
    url = "https://app.private.test/" + name
    wait(f"{name} → {env}", lambda: curl(name, url + "-probe").stdout == env)
    execute(name, "node", "/probe/browser.js", url, env)
    for backend in ("alpha", "beta"):
        logs = docker("logs", prefix + backend + "net").stdout
        assert (f"/{name} " in logs) == (backend == env), logs
    print("verified browser TLS and backend", name, env)


def remove(name):
    docker("rm", "-f", prefix + name)
    containers.remove(name)


def run():
    docker("network", "create", "--internal", "--subnet", "192.0.2.0/24", prefix)
    tls.mkdir()
    (work / "forbidden").mkdir()
    for binary in ("aws", "ssh", "session-manager-plugin"):
        trap = work / "forbidden" / binary
        trap.write_text("#!/bin/sh\ntouch /m/optional-invoked\nexit 127\n")
        trap.chmod(0o755)
    spawn(
        "owner",
        "sleep",
        "infinity",
        opts=(
            "--user",
            f"{os.getuid()}:{os.getgid()}",
            "-v",
            f"{mesh}:/mesh:ro",
            "-v",
            f"{work}:/w",
            "-e",
            "MESH_HOME=/w",
            "-v",
            f"{cli}:/opt/bin:ro",
            *(
                arg
                for path in cli.glob("*.py")
                for arg in ("-v", f"{path}:/opt/lib/blood-mesh/{path.name}:ro")
            ),
            "-v",
            f"{mesh}:/opt/lib/blood-mesh/mesh-core:ro",
        ),
    )
    execute(
        "owner",
        "sh",
        "-ec",
        """
        cd /w/tls
        openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:secp384r1 -nodes \
            -addext 'keyUsage=critical,keyCertSign,cRLSign' -keyout ca.key -out ca.pem -subj /CN=MeshTest -days 1
        openssl req -newkey ec -pkeyopt ec_paramgen_curve:secp384r1 -nodes \
            -keyout key.pem -out req -subj /CN=app.private.test
        echo 'subjectAltName=DNS:app.private.test,DNS:prod.private.test,DNS:public.test' >ext
        openssl x509 -req -in req -CA ca.pem -CAkey ca.key -out server.pem -days 1 -extfile ext
    """,
    )
    (work / "resolv.conf").write_text(
        f"nameserver {control}\noptions attempts:1 timeout:1\n"
    )
    for env in ("alpha", "beta", "public"):
        addr = control if env == "public" else private
        setup = "" if env == "public" else f"ip addr add {private}/32 dev lo;"
        mapping = (
            f"--address=/public.test/{control}"
            if env == "public"
            else f"--address=/private.test/{private}"
        )
        spawn(
            env + "net",
            "sh",
            "-ec",
            f"""
            {setup}
            dnsmasq -k -C /dev/null --no-resolv --no-hosts --bind-interfaces \
              --listen-address={addr} --log-queries --log-facility=- {mapping} &
            exec python3 /probe/backend.py {addr} {env}
        """,
            opts=(
                "-v",
                f"{tls}:/tls:ro",
                *(["--ip", control] if env == "public" else ["--cap-add", "NET_ADMIN"]),
            ),
        )
        host = "public.test" if env == "public" else "app.private.test"
        wait(
            env + " HTTPS",
            lambda: (
                execute(
                    env + "net",
                    "curl",
                    "-fsS",
                    "--cacert",
                    "/tls/ca.pem",
                    "--resolve",
                    f"{host}:443:{addr}",
                    f"https://{host}/control",
                    check=False,
                ).stdout
                == env
            ),
        )
    print("verified two private backends on the same address and public control")
    start = time.monotonic()
    cards = {}
    for name in ("server", "alpha", "beta", "second", "other"):
        (work / name).mkdir(mode=0o700)
        cards[name] = admin("keygen", "/w/" + name)
    admin("init", "/w/admin", "home", cards["server"], "10.77.0.0")
    for env in peers:
        admin("add", "/w/admin", env, cards[env], "gateways")
        admin("policy-segment", "/w/admin", env + "-jobs", env + ":tcp/8443")
        (work / (env + ".json")).write_text(
            json.dumps([service(env), service(env, "prod")])
        )
    for name in ("second", "other"):
        admin(
            "add",
            "/w/admin",
            name,
            cards[name],
            "beta-jobs" if name == "second" else "alpha-jobs",
        )
    for name in cards:
        for file in ("admin.pub", "network.map"):
            (work / name / file).write_bytes((work / "admin" / file).read_bytes())
    spawn(
        "server",
        "/mesh",
        "server",
        "/m",
        "51820",
        opts=(
            "--ip",
            "192.0.2.10",
            "--user",
            "1000:1000",
            "-v",
            f"{mesh}:/mesh:ro",
            "-v",
            f"{work}/server:/m",
        ),
    )
    docker("exec", "-d", prefix + "owner", "/opt/bin/mesh", "enrollment", "serve")
    execute(
        "owner",
        "/opt/bin/mesh",
        "enrollment",
        "ci",
        "build",
        "--repository",
        "owner/repo",
        "--repository-id",
        "123",
        "--owner-id",
        "456",
        "--ref",
        "refs/heads/main",
        "--workflow",
        "test.yml",
        "--allow",
        "alpha:8443",
    )
    for env, name in peers.items():
        services = "/w/" + env + ".json"
        invite = "/w/" + env + ".invite"
        policy(
            "setup",
            env,
            "--classification",
            "nonproduction",
            "--gateway",
            env,
            "--services",
            services,
            "--listener",
            "8443",
            "--output",
            invite,
        )
        policy("pair", invite, "--dir", "/w/" + env, "--services", services)
        grant(env, "build" if env == "alpha" else name)

    first = job("first")
    publish()
    refresher = threading.Thread(target=refresh, daemon=True)
    refresher.start()
    for env, name in peers.items():
        gateway(env)
        worker(name, name)
        assert curl(name, f"https://{private}/", direct=True).returncode == 7
        browser(name, env)
    worker("other", "first")
    url = "https://app.private.test/"
    wait(
        "public control",
        lambda: curl("other", "https://public.test/").stdout == "public",
    )
    source = docker(
        "inspect",
        "-f",
        "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}",
        prefix + "other",
    ).stdout.strip()
    assert f"/ {source}" in docker("logs", prefix + "publicnet").stdout
    assert curl("other", url + "copied").returncode == 97
    assert curl("first", "https://prod.private.test/").returncode == 97
    assert "/copied " not in docker("logs", prefix + "alphanet").stdout
    policy(
        "verify",
        "alpha",
        "--allow",
        "/w/alpha/app-allowed.json",
        "--deny",
        "/w/alpha/app-denied.json",
        "--denied-device",
        "other",
    )
    # An out-of-band device removal must leave the other job usable.
    with lock:
        grant("alpha", "other")
        publish()
        before = json.loads((work / "alpha/gateway.json").read_text())
        assert len(before["Grants"]) == 2
        admin("revoke", "/w/admin", "other")
        publish()
        after = json.loads((work / "alpha/gateway.json").read_text())
        assert [g["Peer"] for g in after["Grants"]] == [first]
    assert curl("first", url + "survives").stdout == "alpha"
    # Keep the second device, endpoint and grant unchanged. Only the signed
    # gateway key changes. The same browser must work again after restoration.
    remove("second")
    original = json.loads((work / "second/apps.json").read_text())
    wrong = json.loads((work / "first/apps.json").read_text())["GatewayID"]
    assert wrong != original["GatewayID"]
    signed("second", "apps.json", dict(original, GatewayID=wrong))
    worker("second", "second")
    wait(
        "pinned worker startup",
        lambda: curl("second", "https://public.test/").stdout == "public",
    )
    assert curl("second", url + "wrong-pin").returncode in (28, 97)
    assert "/wrong-pin " not in docker("logs", prefix + "betanet").stdout
    remove("second")
    signed("second", "apps.json", original)
    worker("second", "second")
    browser("second", "beta")
    elapsed = time.monotonic() - start
    assert elapsed < 600
    print("signed mesh setup through first allow and deny", elapsed)
    remove("first")
    remove("second")
    with ThreadPoolExecutor(2) as pool:
        list(pool.map(managed, ["first", "second"], ["alpha", "beta"]))
    assert (
        execute("first", "readlink", "/proc/self/ns/net").stdout
        != execute("second", "readlink", "/proc/self/ns/net").stdout
    )
    remove("first")
    with lock:
        execute("owner", "python3", "/probe/issue.py", "release", "first")
        assert job("replacement") != first
        peers["alpha"] = "replacement"
        publish()
    snapshot = json.loads((work / "alpha/gateway.json").read_text())
    assert all(g["Peer"] != first for g in snapshot["Grants"])
    worker("replacement", "replacement")
    browser("replacement", "alpha")
    remove("alpha")
    assert curl("replacement", url).returncode != 0
    with lock:
        publish()
    gateway("alpha")
    browser("replacement", "alpha")
    docker(
        "exec",
        "-d",
        prefix + "replacement",
        "sh",
        "-c",
        "python3 -u /probe/revoke.py >/tmp/result 2>&1",
    )
    wait(
        "established idle and active streams",
        lambda: (
            execute("replacement", "test", "-e", "/tmp/ready", check=False).returncode
            == 0
        ),
    )
    with lock:
        stop.set()
        del peers["alpha"]
        execute("replacement", "sh", "-ec", f"echo {time.monotonic()} >/tmp/revoke")
        policy("revoke", "app", "--environment", "alpha", "--to", "build")
    refresher.join()
    wait(
        "stale policy cutoff",
        lambda: (
            execute(
                "replacement", "grep", "-q", "closed_s", "/tmp/result", check=False
            ).returncode
            == 0
        ),
        60,
    )
    result = execute("replacement", "cat", "/tmp/result").stdout.splitlines()[-1]
    dnslog = docker("logs", prefix + "publicnet").stderr
    assert "public.test" in dnslog and "private.test" not in dnslog, dnslog
    assert not errors, errors
    assert not list(work.glob("*/optional-invoked"))
    execute("owner", "python3", "/probe/issue.py", "release", "replacement")
    for env in ("alpha", "beta"):
        policy("retire", env)
        assert (
            execute(
                "owner",
                "/opt/bin/mesh",
                "app",
                "refresh",
                "--dir",
                "/w/" + env,
                "--once",
                check=False,
            ).returncode
            != 0
        )
    report = dict(
        setup_seconds=elapsed,
        public_private_queries=0,
        revocation=json.loads(result),
        browsers={"first": "alpha", "second": "beta", "replacement": "alpha"},
        denied=["copied grant", "wrong gateway key", "production", "retired gateway"],
        public_direct=True,
        concurrent_managed_browsers=2,
        verified_gateway="alpha",
    )
    (work / "results.json").write_text(json.dumps(report, indent=2))
    print(report)


try:
    run()
except Exception:
    for name in sorted(containers):
        print(name, docker("logs", "--tail", "10", prefix + name, check=False).stderr)
    if "replacement" in containers:
        print(execute("replacement", "cat", "/tmp/result", check=False).stdout)
    raise
finally:
    stop.set()
    if containers:
        docker("rm", "-f", *(prefix + name for name in containers), check=False)
    docker("network", "rm", prefix, check=False)
