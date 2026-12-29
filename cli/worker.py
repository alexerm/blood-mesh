"""Launch a signed app profile in the current job's isolated network namespace."""

import argparse
from contextlib import contextmanager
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
    excluded = ("AWS_", "SSH_", "ACTIONS_ID_TOKEN_REQUEST_", "GOOGLE_APPLICATION_CREDENTIALS",
                "AZURE_CLIENT_SECRET", "KUBECONFIG")
    return {k: v for k, v in source.items() if not k.startswith(excluded)}


def profile(device, core, subject):
    path = device / "apps.json"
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


def stop(child):
    if child.poll() is None:
        child.terminate()
        try:
            child.wait(timeout=5)
        except sp.TimeoutExpired:
            child.kill()
            child.wait()


@contextmanager
def proxy(device, core, helper):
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
        device / "apps.json",
        "-listen",
        "127.0.0.1:0",
    ]
    with sp.Popen(args, stdout=sp.DEVNULL, stderr=sp.PIPE, env=job_environment(os.environ)) as child:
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
                        import threading

                        def drain():
                            while child.stderr.read(8192):
                                pass

                        thread = threading.Thread(target=drain, daemon=True)
                        thread.start()
                        try:
                            yield match[1].decode()
                        finally:
                            stop(child)
                            thread.join()
                        return
                    if time.monotonic() >= deadline:
                        break
            raise RuntimeError("private app proxy did not start")
        finally:
            stop(child)


_PLAYWRIGHT = """
const config = source.default || source;
function managed(use = {}) {
    const launch = use.launchOptions || {};
    if ((use.browserName && use.browserName !== 'chromium') || use.connectOptions ||
        use.ignoreHTTPSErrors || launch.ignoreDefaultArgs)
        throw new Error('Private apps require local Chromium with certificate validation');
    const proxy = {server};
    const args = [...(launch.args || []), '--disable-quic', '--dns-prefetch-disable',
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


def probe(address, url, entries):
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
        dns="unmatched",
        gateway="unknown",
        tcp="untested",
        tls="untested",
        http=None,
    )
    for entry in entries:
        if entry["Host"] == host and entry["Port"] == port:
            status.update(dns="protected", service=entry["Service"])
            if entry["Expiry"] > time.time():
                status["grant"] = "active"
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
        status.update(tls="verified", http=int(result.stdout))
    return status


def main(argv, device, core, helper):
    run = argv[0] == "run"
    parser = argparse.ArgumentParser(prog="mesh " + argv[0])
    parser.add_argument("--as", dest="subject", required=run)
    if run:
        parser.add_argument("cmd", nargs=argparse.REMAINDER)
    else:
        parser.add_argument("url")
    args = parser.parse_args(argv[1:])
    data = profile(device, core, args.subject)

    def cancel(sig, frame):
        raise SystemExit(128 + sig)

    signal.signal(signal.SIGTERM, cancel)
    signal.signal(signal.SIGHUP, cancel)
    with proxy(device, core, helper) as address:
        if not run:
            info = probe(address, args.url, data["Apps"])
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
            with sp.Popen(cmd, env=env) as proc:
                try:
                    code = proc.wait()
                    return code if code >= 0 else 128 - code
                finally:
                    stop(proc)
