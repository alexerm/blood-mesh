"""TLS transport for device enrollment. A private invitation pins one leaf certificate."""

import base64
import fcntl
import hashlib
import hmac
from http.client import HTTPSConnection, HTTPException
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import ipaddress
import json
import os
from pathlib import Path
import re
import socket
import ssl
import subprocess
import tempfile
import threading
from urllib.parse import urlsplit


_PREFIX = "bloodmesh:enroll:v1:"
_PATH = "/v1/enroll"
_MAX_BODY = 32 * 1024
_MAX_PROFILE = 1024 * 1024


def _url(value):
    if not isinstance(value, str) or not value.isascii() or not value.isprintable():
        raise ValueError("invalid enrollment URL")
    try:
        parts = urlsplit(value)
        host = parts.hostname
        port = parts.port
    except ValueError:
        raise ValueError("invalid enrollment URL") from None
    if not host or port == 0 or parts.scheme != "https" or len(host) > 253:
        raise ValueError("expected https://host:port")
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        if not re.fullmatch(r"[a-z0-9.-]+", host) or any(
            not label or len(label) > 63 or label.startswith("-") or label.endswith("-")
            for label in host.split(".")
        ):
            raise ValueError("invalid enrollment hostname") from None
        authority = host
        san = "DNS:" + host
    else:
        if "%" in host:
            raise ValueError("scoped addresses are unsupported")
        authority = f"[{host}]" if address.version == 6 else host
        san = "IP:" + host
    origin = "https://" + authority + (f":{port}" if port else "")
    if value not in (origin, origin + "/", origin + _PATH):
        raise ValueError("expected an HTTPS origin or /v1/enroll endpoint")
    return origin + _PATH, san


def _write(path, data):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as out:
        out.write(data)
    os.replace(out.name, path)


def endpoint(home: Path, url: str | None = None) -> dict:
    """A stable key keeps existing invitation pins valid across service restarts."""
    root = home / "enrollment-tls"
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    if root.is_symlink() or root.stat().st_uid != os.getuid() or root.stat().st_mode & 0o077:
        raise ValueError("enrollment-tls must be a private directory owned by you")
    with (root / "lock").open("a") as lock:
        os.fchmod(lock.fileno(), 0o600)
        fcntl.flock(lock, fcntl.LOCK_EX)
        config = root / "url"
        if url is None:
            url = config.read_text() if config.exists() else "https://localhost:8443"
        url, san = _url(url)
        cert = root / "cert.pem"
        key = root / "key.pem"
        if not key.exists() and not cert.exists():
            with tempfile.TemporaryDirectory(dir=root) as tmp:
                private = Path(tmp) / "key.pem"
                public = Path(tmp) / "cert.pem"
                subprocess.run(
                    [
                        "openssl",
                        "req",
                        "-new",
                        "-x509",
                        "-newkey",
                        "ec",
                        "-pkeyopt",
                        "ec_paramgen_curve:secp384r1",
                        "-sha384",
                        "-nodes",
                        "-days",
                        "365",
                        "-subj",
                        "/CN=Blood Mesh Enrollment",
                        "-addext",
                        "subjectAltName=" + san,
                        "-addext",
                        "basicConstraints=critical,CA:FALSE",
                        "-addext",
                        "extendedKeyUsage=serverAuth",
                        "-keyout",
                        private,
                        "-out",
                        public,
                    ],
                    check=True,
                    timeout=15,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.PIPE,
                )
                for src, dst in [(private, key), (public, cert)]:
                    src.chmod(0o600)
                    src.replace(dst)
        if not key.is_file() or not cert.is_file() or key.stat().st_mode & 0o077:
            raise ValueError("restore the private enrollment certificate and key with mode 0600")
        der = ssl.PEM_cert_to_DER_cert(cert.read_text())
        if not config.exists() or config.read_text() != url:
            _write(config, url.encode())
        return {"url": url, "pin": hashlib.sha256(der).hexdigest()}


def _validate(data):
    if not isinstance(data, dict) or not all(isinstance(s, str) for s in data.values()):
        raise ValueError("invalid invitation")
    if set(data) == {"url", "pin", "token"}:
        if not re.fullmatch(r"[a-zA-Z0-9_-]{43}", data["token"]):
            raise ValueError("invalid invitation token")
    elif set(data) == {"url", "pin", "policy"}:
        if not re.fullmatch(r"[a-zA-Z0-9_-]{1,128}", data["policy"]):
            raise ValueError("invalid invitation policy")
    else:
        raise ValueError("invalid invitation fields")
    if not re.fullmatch("[a-f0-9]{64}", data["pin"]) or _url(data["url"])[0] != data["url"]:
        raise ValueError("invalid invitation endpoint")


def invitation(data: dict) -> str:
    _validate(data)
    raw = json.dumps(data, separators=(",", ":")).encode()
    return _PREFIX + base64.urlsafe_b64encode(raw).decode().rstrip("=")


def _unique(items):
    result = dict(items)
    if len(result) != len(items):
        raise ValueError("duplicate field")
    return result


def parse(text: str) -> dict:
    encoded = text.removeprefix(_PREFIX)
    if text == encoded or not re.fullmatch("[A-Za-z0-9_-]{1,2048}", encoded):
        raise ValueError("invalid enrollment invitation")
    try:
        raw = base64.urlsafe_b64decode(encoded + "=" * (-len(encoded) % 4))
        if base64.urlsafe_b64encode(raw).decode().rstrip("=") != encoded:
            raise ValueError
        data = json.loads(raw.decode(), object_pairs_hook=_unique)
        _validate(data)
        return data
    except (ValueError, RecursionError):
        raise ValueError("invalid enrollment invitation") from None


def _context(protocol):
    ctx = ssl.SSLContext(protocol)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    # Python 3.15 exposes OpenSSL's TLS 1.3 group and cipher preferences.
    if hasattr(ctx, "set_ciphersuites"):
        ctx.set_ciphersuites("TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256")
    if hasattr(ctx, "get_groups") and "SecP384r1MLKEM1024" in ctx.get_groups():
        ctx.set_groups("SecP384r1MLKEM1024:X25519MLKEM768:P-521:P-384:X25519:P-256")
    return ctx


def post(invite: dict, payload: dict) -> bytes:
    """Validate the peer on the same socket before transmitting any credential."""
    _validate(invite)
    parts = urlsplit(invite["url"])
    body = json.dumps(payload, separators=(",", ":"), allow_nan=False).encode()
    if len(body) > _MAX_BODY:
        raise ValueError("enrollment request too large")
    ctx = _context(ssl.PROTOCOL_TLS_CLIENT)
    # The out-of-band leaf fingerprint is the trust anchor for this self-signed service.
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    conn = HTTPSConnection(parts.hostname, parts.port, context=ctx, timeout=45)
    conn.auto_open = False
    try:
        conn.connect()
        pin = hashlib.sha256(conn.sock.getpeercert(binary_form=True)).hexdigest()
        if not hmac.compare_digest(pin, invite["pin"]):
            raise ValueError("enrollment certificate mismatch, ask for a new invitation")
        conn.request(
            "POST", _PATH, body, {"Content-Type": "application/json", "Connection": "close"}
        )
        with conn.getresponse() as response:
            if response.status == 403:
                msg = response.read(256).decode(errors="replace")
                raise ValueError(msg if msg and msg.isprintable() else "enrollment refused")
            if response.status != 200:
                raise ValueError("enrollment unavailable, retry later")
            data = response.read(_MAX_PROFILE + 1)
            if not data or len(data) > _MAX_PROFILE:
                raise ValueError("invalid profile size")
            return data
    except (OSError, HTTPException):
        raise ValueError("enrollment service unavailable, check the address and retry") from None
    finally:
        conn.close()


class _Request(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass  # Request lines and bodies may contain credentials.

    def reply(self, status, data):
        self.send_response(status)
        content = "application/octet-stream" if self.path == "/v1/join" else "application/json"
        self.send_header("Content-Type", content if status == 200 else "text/plain")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(data)

    def do_POST(self):
        if self.path in ("/v1/join", "/v1/leave") and self.server.join_job:
            auth = self.headers.get_all("Authorization", [])
            policy = self.headers.get_all("X-Mesh-Policy", [])
            if (
                len(auth) != 1
                or len(policy) != 1
                or "Transfer-Encoding" in self.headers
                or self.headers.get_all("Content-Length", []) not in ([], ["0"])
                or not re.fullmatch(r"Bearer [!-~]{1,16384}", auth[0])
            ):
                return self.reply(400, b"Expected a policy and bearer token")
            try:
                if self.path == "/v1/leave":
                    self.server.release_job(policy[0], auth[0][7:])
                    return self.reply(200, b"{}")
                apps = self.headers.get_all("X-Mesh-Apps", [])
                if apps:
                    if len(apps) != 1 or not re.fullmatch("[0-9a-f]{64}", apps[0]):
                        return self.reply(400, b"Expected a worker key")
                    ticket = self.server.join_job(policy[0], auth[0][7:], apps[0])
                else:
                    ticket = self.server.join_job(policy[0], auth[0][7:])
            except ValueError as exc:
                return self.reply(403, str(exc).encode()[:256])
            except Exception:
                return self.reply(503, b"Ticket unavailable")
            return self.reply(200, ticket)
        if self.path != _PATH:
            return self.reply(404, b"Unknown endpoint")
        lengths = self.headers.get_all("Content-Length", [])
        if (
            len(lengths) != 1
            or not re.fullmatch("[0-9]{1,5}", lengths[0])
            or int(lengths[0]) > _MAX_BODY
            or "Transfer-Encoding" in self.headers
            or self.headers.get_content_type() != "application/json"
        ):
            return self.reply(400, b"Expected a bounded JSON request")
        try:
            raw = self.rfile.read(int(lengths[0]))
            if len(raw) != int(lengths[0]):
                raise ValueError
            body = json.loads(raw.decode(), object_pairs_hook=_unique)
            if not isinstance(body, dict):
                raise ValueError
        except (ValueError, RecursionError):
            return self.reply(400, b"Invalid request")
        try:
            profile = self.server.enroll(body)
        except ValueError as exc:
            return self.reply(403, str(exc).encode()[:256])
        except Exception:
            return self.reply(503, b"Enrollment unavailable")
        self.reply(200, profile)


class _Server(ThreadingHTTPServer):
    request_queue_size = 128

    def process_request(self, request, address):
        if not self.slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, address)
        except Exception:
            self.slots.release()
            raise

    def process_request_thread(self, request, address):
        try:
            request.settimeout(10)
            with self.context.wrap_socket(request, server_side=True) as tls:
                self.finish_request(tls, address)
        except OSError:
            pass
        finally:
            request.close()
            self.slots.release()

    def handle_error(self, request, address):
        pass


def _server(home, bind, port, handler, join_job=None, release_job=None):
    root = home / "enrollment-tls"
    context = _context(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(root / "cert.pem", root / "key.pem")

    class BoundServer(_Server):
        address_family = (
            socket.AF_INET6 if ipaddress.ip_address(bind).version == 6 else socket.AF_INET
        )

    server = BoundServer((bind, port), _Request)
    server.context = context
    server.slots = threading.BoundedSemaphore(128)
    server.enroll = handler
    server.join_job = join_job
    server.release_job = release_job
    return server


def serve(home: Path, bind: str, handler, join_job=None, release_job=None):
    url = endpoint(home)["url"]
    with _server(home, bind, urlsplit(url).port or 443, handler, join_job, release_job) as server:
        print(f"Enrollment listening on {bind}:{server.server_port} for {url}", flush=True)
        server.serve_forever()
