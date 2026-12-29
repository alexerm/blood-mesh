"""Launch a signed app profile in the current job's isolated network namespace."""

import argparse
from contextlib import contextmanager
import socket
import sys
import threading
import json
import os
from pathlib import Path
import re
import selectors
import signal
import subprocess as sp
import tempfile
import time
from urllib.parse import urlsplit


def job_environment(source):
    # Job credentials are scoped by the launcher. Keep enrollment and gateway
    # credentials out of both the helper and the process it fronts.
    allowed = {
        "PATH",
        "HOME",
        "LANG",
        "LC_ALL",
        "TERM",
        "TZ",
        "CI",
        "USER",
        "PLAYWRIGHT_BROWSERS_PATH",
        "NODE_PATH",
    }
    return {k: v for k, v in source.items() if k in allowed}


@contextmanager
def isolated():
    error = "use a dedicated non-root Docker job with --cap-drop=ALL --security-opt=no-new-privileges"
    if (
        sys.platform != "linux"
        or os.geteuid() == 0
        or not Path("/.dockerenv").is_file()
    ):
        raise RuntimeError(error)
    status = dict(
        line.split(":", 1)
        for line in Path("/proc/self/status").read_text().splitlines()
    )
    if int(status["CapBnd"], 16) or int(status["NoNewPrivs"]) != 1:
        raise RuntimeError(error)
    # Initial Linux network and PID namespaces belong to the host.
    if (
        Path("/proc/self/ns/net").stat().st_ino in (4026531997, 4026531837)
        or Path("/proc/self/ns/pid").stat().st_ino == 4026531836
    ):
        raise RuntimeError(error)
    if any(
        (Path.home() / name).exists()
        for name in (
            ".aws",
            ".ssh",
            ".kube",
            ".azure",
            ".config/gcloud",
            ".netrc",
            "/var/run/docker.sock",
            "/run/secrets",
            "/var/run/secrets",
        )
    ):
        raise RuntimeError(
            "remove mounted credentials and host control sockets from the job"
        )
    # Abstract sockets are scoped by network namespace, even across filesystems.
    with socket.socket(socket.AF_UNIX) as lock:
        try:
            lock.bind(b"\x00blood-mesh-private-app-worker")
        except OSError:
            raise RuntimeError("a worker already owns this network namespace") from None
        yield


@contextmanager
def snapshot(device):
    # Both verifiers consume this private copy. Publishing a new profile replaces
    # only the source files and cannot switch the selected subject during startup.
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "apps.json"
        for name in ("apps.json", "apps.json.sig"):
            dest = Path(tmp) / name
            dest.write_bytes((device / name).read_bytes())
            dest.chmod(0o400)
        yield path


def profile(device, core, subject, path):
    sp.check_output([core, "app-verify", device, path])
    data = json.loads(path.read_bytes())
    card = sp.check_output([core, "card", device]).decode().strip()
    if len(card) != 128 or data["Peer"] != card[64:]:
        raise ValueError("app profile belongs to another device")
    if subject is not None and subject != data["Subject"]:
        raise ValueError("identity does not match the signed profile")
    if subject is not None and not any(
        entry["Expiry"] > time.time() for entry in data["Apps"]
    ):
        raise ValueError("app grant expired")
    return data


def stop(child, group=True):
    if not group:
        if child.poll() is None:
            child.terminate()
            try:
                child.wait(timeout=2)
            except sp.TimeoutExpired:
                child.kill()
                child.wait()
        return
    try:
        os.killpg(child.pid, signal.SIGTERM)
        try:
            child.wait(timeout=2)
        except sp.TimeoutExpired:
            pass
        os.killpg(child.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    child.wait()


@contextmanager
def proxy(device, core, helper, path, group):
    server = (device / "endpoint").read_text().strip()
    args = [
        helper,
        "-mesh",
        core,
        "-server",
        server,
        "-dir",
        device,
        "-apps",
        path,
        "-listen",
        "127.0.0.1:0",
    ]
    with sp.Popen(
        args,
        stdout=sp.DEVNULL,
        stderr=sp.PIPE,
        env=job_environment(os.environ),
        start_new_session=group,
    ) as child:
        try:
            deadline = time.monotonic() + 35
            with selectors.DefaultSelector() as selector:
                selector.register(child.stderr, selectors.EVENT_READ)
                pending = b""
                while selector.select(max(0, deadline - time.monotonic())):
                    block = os.read(child.stderr.fileno(), 4096)
                    if not block:
                        break
                    pending = (pending + block)[-8192:]
                    match = re.search(
                        rb"SOCKS5 listening on (127\.0\.0\.1:[0-9]+) ", pending
                    )
                    if match:
                        # Keep draining logs without writing any app hostnames to job output.

                        def drain():
                            while child.stderr.read(8192):
                                pass

                        thread = threading.Thread(target=drain, daemon=True)
                        thread.start()
                        try:
                            yield match[1].decode(), child
                        finally:
                            stop(child, group)
                            thread.join(timeout=2)
                        return
                    if time.monotonic() >= deadline:
                        break
            raise RuntimeError("private app proxy did not start")
        finally:
            if child.poll() is None:
                stop(child, group)


_PLAYWRIGHT = """
const config = source.default || source;
function managed(use = {}) {
    const launch = use.launchOptions || {};
    if ((use.browserName && use.browserName !== 'chromium') || use.connectOptions ||
        use.ignoreHTTPSErrors || use.proxy || use.contextOptions?.ignoreHTTPSErrors ||
        use.contextOptions?.proxy || launch.ignoreDefaultArgs || launch.proxy ||
        launch.args?.length || launch.env || launch.ignoreHTTPSErrors)
        throw new Error('Private apps require local Chromium with certificate validation');
    const proxy = {server};
    const args = ['--disable-quic', '--dns-prefetch-disable',
        '--disable-features=DnsOverHttps,AsyncDns', '--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1'];
    return {...use, proxy, launchOptions: {...launch, args, proxy}};
}
module.exports = {...config, use: managed(config.use),
    projects: config.projects?.map(project => ({...project,
        use: managed({...config.use, ...project.use})}))};
"""


@contextmanager
def browser(command, proxy_address, cwd):
    if Path(command[0]).name != "playwright" or command[1:2] != ["test"]:
        yield command
        return
    if any(arg.startswith(("--config", "-c", "--browser")) for arg in command[2:]):
        raise ValueError("use a project playwright.config file and Chromium")
    configs = [
        p
        for p in cwd.glob("playwright.config.*")
        if p.suffix in (".js", ".cjs", ".mjs", ".ts", ".cts", ".mts")
    ]
    if len(configs) > 1:
        raise ValueError("choose a single playwright.config file")
    with tempfile.NamedTemporaryFile("w", prefix=".mesh-", suffix=".cjs", dir=cwd) as f:
        source = "require(" + json.dumps(str(configs[0])) + ")" if configs else "{}"
        f.write(
            "const source = "
            + source
            + ";\nconst server = "
            + json.dumps("socks5://" + proxy_address)
            + ";\n"
            + _PLAYWRIGHT
        )
        f.flush()
        yield [*command, "--config", f.name]


def probe(address, url, entries, protected=()):
    try:
        target = urlsplit(url)
        host = target.hostname
        port = 443 if target.port is None else target.port
        if (
            target.scheme != "https"
            or not port
            or not host
            or not host.isascii()
            or not all(label.replace("-", "").isalnum() for label in host.split("."))
        ):
            raise ValueError
    except ValueError:
        raise ValueError("expected an HTTPS app URL") from None
    status = dict(
        grant="denied",
        authorization="unconfirmed",
        dns="protected"
        if any(host == suffix or host.endswith("." + suffix) for suffix in protected)
        else "unmatched",
        gateway="unknown",
        tcp="untested",
        tls="untested",
        http=None,
    )
    for entry in entries:
        if entry["Host"] == host and entry["Port"] == port:
            status.update(dns="protected", service=entry["Service"])
            if entry["Expiry"] > time.time():
                status["grant"] = "locally-unexpired"
                break
    else:
        return status
    result = sp.run(
        [
            "curl",
            "--disable",
            "--silent",
            "--head",
            "--max-time",
            "12",
            "--noproxy",
            "",
            "--socks5-hostname",
            address,
            "--output",
            os.devnull,
            "--write-out",
            "%{http_code}",
            f"https://{host}:{port}/",
        ],
        capture_output=True,
        env=job_environment(os.environ),
        text=True,
        timeout=15,
    )
    status["tcp"] = "unconfirmed"
    if result.returncode in (0, 35, 51, 60):
        status.update(tcp="connected", gateway="reachable", tls="failed")
    if (
        result.returncode == 0
        and result.stdout.isdecimal()
        and 100 <= int(result.stdout) < 600
    ):
        status.update(
            tls="verified", authorization="confirmed", http=int(result.stdout)
        )
    return status


def main(argv, device, core, helper):
    if argv[1:] in (["--help"], ["-h"]):
        return launch(argv, device, core, helper, None)
    with isolated():
        if argv == ["run", "--check-runtime"]:
            return 0
        with snapshot(device) as path:
            return launch(argv, device, core, helper, path)


def launch(argv, device, core, helper, path):
    run = argv[0] == "run"
    parser = argparse.ArgumentParser(
        prog="mesh " + argv[0],
        epilog="Run mesh run --check-runtime to verify job isolation before enrollment."
        if run
        else None,
    )
    parser.add_argument("--as", dest="subject", required=run)
    if run:
        parser.add_argument("cmd", nargs=argparse.REMAINDER)
    else:
        parser.add_argument("url")
    args = parser.parse_args(argv[1:])
    data = profile(device, core, args.subject, path)

    def cancel(sig, frame):
        raise SystemExit(128 + sig)

    signal.signal(signal.SIGTERM, cancel)
    signal.signal(signal.SIGHUP, cancel)
    with proxy(device, core, helper, path, run) as (address, child):
        if not run:
            info = probe(address, args.url, data["Apps"], data["Protected"])
            print(json.dumps(dict(identity=data["Subject"], **info)))
            return int(info["http"] is None)
        command = args.cmd[1:] if args.cmd[:1] == ["--"] else args.cmd
        if not command:
            parser.error("supply a command after --")
        url = "socks5h://" + address
        env = dict(
            job_environment(os.environ),
            MESH_PROXY=url,
            ALL_PROXY=url,
            all_proxy=url,
            NO_PROXY="",
            no_proxy="",
        )
        for key in ("http_proxy", "HTTP_PROXY", "https_proxy", "HTTPS_PROXY"):
            env.pop(key, None)
        with browser(command, address, Path.cwd()) as cmd:
            return supervise(cmd, env, child)


@contextmanager
def reap_workload():
    if sys.platform != "linux":
        yield
        return

    # A browser can start another session. Adopt orphaned descendants even
    # when they leave the command's process group.
    import ctypes

    libc = ctypes.CDLL(None, use_errno=True)
    get_subreaper, set_subreaper = 37, 36
    previous = ctypes.c_int()

    def prctl(option, value):
        if libc.prctl(option, value, 0, 0, 0) != 0:
            raise OSError(ctypes.get_errno(), "worker subreaper unavailable")

    def children():
        return set(map(int, Path("/proc/thread-self/children").read_text().split()))

    existing = children()
    prctl(get_subreaper, ctypes.byref(previous))
    prctl(set_subreaper, 1)
    try:
        yield
    finally:
        try:
            # Reaping one generation can adopt the next. Leave the proxy
            # and any children that predate the workload to their owners.
            while pending := children() - existing:
                for pid in pending:
                    try:
                        os.kill(pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                    os.waitpid(pid, 0)
        finally:
            prctl(set_subreaper, previous.value)


def supervise(cmd, env, child):
    with reap_workload(), sp.Popen(cmd, env=env, start_new_session=True) as proc:
        try:
            while child.poll() is None:
                try:
                    code = proc.wait(timeout=0.1)
                    return code if code >= 0 else 128 - code
                except sp.TimeoutExpired:
                    continue
            raise RuntimeError("private app proxy stopped")
        finally:
            stop(proc)
