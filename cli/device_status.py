"""Read-only checks for the current Blood Mesh profile."""

import argparse
import ipaddress
import json
from pathlib import Path
import platform
import subprocess as sp

PROXY = "127.0.0.1:1080"


def target(value):
    host, sep, port = value.rpartition(":")
    if (
        not sep
        or not port.isascii()
        or not port.isdecimal()
        or len(port) > 5
        or not 1 <= int(port) <= 65535
    ):
        raise argparse.ArgumentTypeError("Use HOST:PORT with port 1 through 65535.")
    if len(host) > 253 or any(
        not 1 <= len(label) <= 63 or not label.isascii() or not label.replace("-", "").isalnum()
        for label in host.split(".")
    ):
        raise argparse.ArgumentTypeError("Use a hostname or IPv4 address without a path.")
    return f"{host}:{int(port)}"


def endpoint(path):
    try:
        host, _, port = path.read_text().strip().partition(":")
        return target(f"{ipaddress.IPv4Address(host)}:{port}")
    except (OSError, ValueError, argparse.ArgumentTypeError):
        return None


def inspect(home, core):
    device = home / "device"
    owner = endpoint(home / "endpoint")
    info = dict(state="not_set_up", owner_endpoint=owner, server_connected=False)
    if not device.exists():
        if owner:
            info.update(
                state="owner",
                next="Run mesh invite to add a device. This owner can also join as a peer.",
            )
        elif (home / "endpoint").exists():
            info.update(
                state="incomplete", next="Restore the owner endpoint from your setup backup."
            )
        elif (home / "pending/device.key").is_file():
            info.update(
                state="pending",
                next="Resume enrollment with the same invitation or import the approved profile.",
            )
        else:
            setup = "mesh setup --ssh user@server"
            if platform.system() == "Linux":
                setup += " or mesh setup locally with systemd"
            info["next"] = f"Ask your owner for an invitation. To host a network, run {setup}."
        return info
    server = endpoint(device / "endpoint")
    info.update(
        state="incomplete",
        endpoint=server,
        next="Check MESH_HOME and restore the device profile from backup.",
    )
    if not server or not (device / "device.key").is_file():
        return info

    def native(*args):
        return sp.run([core, *args], capture_output=True, text=True, timeout=4)

    try:
        running = native("status", device, "json")
        if running.returncode:
            identity = native("identity", device)
            if identity.returncode:
                return info
            address, name = identity.stdout.strip().split()
            info.update(
                state="enrolled",
                name=name,
                address=address,
                next="Start mesh proxy in another terminal. Use SOCKS5 with remote DNS at "
                + PROXY
                + ".",
            )
            return info
        live = json.loads(running.stdout)
        info.update(
            name=live["name"],
            address=live["address6"],
            network=live["network"],
            peer_count=len(live["peers"]),
            server_connected=live["server_connected"] is True,
        )
        if info["server_connected"]:
            info.update(
                state="connected", next="Test an HTTP service with mesh doctor --check HOST:PORT."
            )
        else:
            info.update(
                state="disconnected",
                next=f"Check UDP reachability to {server} and confirm membership with the owner.",
            )
    except (sp.TimeoutExpired, OSError, ValueError, KeyError, TypeError):
        info.update(state="unavailable", next="Check the local mesh process and CLI installation.")
    return info


def check(info, address):
    service = info["service"] = dict(target=address, reachable=None)
    if not info["server_connected"]:
        return
    service["reachable"] = False
    # Ignore curlrc and NO_PROXY. Only the HTTP status code leaves the probe.
    try:
        result = sp.run(
            [
                "curl",
                "--disable",
                "--silent",
                "--head",
                "--max-time",
                "5",
                "--noproxy",
                "",
                "--socks5-hostname",
                PROXY,
                "--output",
                "/dev/null",
                "--write-out",
                "%{http_code}",
                f"http://{address}/",
            ],
            timeout=7,
            capture_output=True,
            text=True,
        )
    except FileNotFoundError:
        info["next"] = "Install curl to check an HTTP service."
        return
    except (sp.TimeoutExpired, OSError):
        result = None
    if (
        result
        and result.returncode == 0
        and result.stdout.isdecimal()
        and 100 <= int(result.stdout) < 600
    ):
        service.update(reachable=True, http_status=int(result.stdout))
        info.pop("next")
    else:
        info["next"] = f"Check mesh proxy at {PROXY}, the service port and mesh access rules."


def show(home: Path, core: Path, argv: list[str]):
    command = argv[0]
    parser = argparse.ArgumentParser(prog=f"mesh {command}")
    parser.add_argument("--json", action="store_true", help="Print machine-readable state")
    if command == "doctor":
        parser.add_argument(
            "--check",
            metavar="HOST:PORT",
            type=target,
            help=f"Try an HTTP HEAD request through SOCKS5 at {PROXY}",
        )
    args = parser.parse_args(argv[1:])
    info = inspect(home, core)
    if getattr(args, "check", None):
        check(info, args.check)
    service = info.get("service")
    if args.json:
        print(json.dumps(info))
    else:
        print(
            {
                "owner": "Network owner configured",
                "disconnected": "Enrolled, waiting for the coordinator",
                "incomplete": "Incomplete profile",
                "unavailable": "Local status unavailable",
                "enrolled": "Enrolled, client stopped",
            }.get(info["state"], info["state"].replace("_", " ").capitalize())
        )
        if info["owner_endpoint"]:
            print("Owner coordinator", info["owner_endpoint"])
        if "name" in info:
            print(info["name"], info["address"], "via", info["endpoint"])
        if "network" in info:
            print("Network", info["network"], "·", info["peer_count"], "known peers")
        if service:
            print(
                service["target"],
                f"responded with HTTP {service['http_status']}"
                if service["reachable"]
                else "check failed"
                if service["reachable"] is False
                else "check skipped",
            )
        if info.get("next"):
            print(info["next"])
    return int(
        command == "doctor"
        and (not info["server_connected"] or bool(service and not service["reachable"]))
    )
