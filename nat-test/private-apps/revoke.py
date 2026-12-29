"""Observe two established HTTPS streams and repeatedly open fresh ones."""

import concurrent.futures
import json
import socket
import ssl
import time
from pathlib import Path

tls = ssl.create_default_context(cafile="/ca.pem")
host = b"app.private.test"


def connect(path):
    sock = socket.create_connection(("127.0.0.1", 1080), 3)
    sock.sendall(b"\x05\x01\x00")
    assert sock.recv(2, socket.MSG_WAITALL) == b"\x05\x00"
    sock.sendall(b"\x05\x01\x00\x03" + bytes([len(host)]) + host + b"\x01\xbb")
    reply = sock.recv(10, socket.MSG_WAITALL)
    if reply[1:2] != b"\x00":
        sock.close()
        return None
    assert reply[3] == 1
    stream = tls.wrap_socket(sock, server_hostname=host.decode())
    stream.sendall(b"GET /" + path + b" HTTP/1.0\r\nHost: " + host + b"\r\n\r\n")
    response = b""
    while b"\r\n\r\nalpha" not in response:
        part = stream.recv(4096)
        assert part and len(response) < 8192
        response += part
    return stream


def observe(stream):
    last = start
    while time.monotonic() - start < 60:
        stream.settimeout(max(0.01, 60 - (time.monotonic() - start)))
        try:
            if not stream.recv(16384):
                break
        except ConnectionResetError:
            break
        last = time.monotonic()
    closed = time.monotonic() - start
    assert closed <= 60, "connection survived revocation deadline"
    return {"last_byte_s": last - start, "closed_s": closed}


idle = connect(b"idle")
busy = connect(b"busy")
assert idle and busy
Path("/tmp/ready").touch()
while not Path("/tmp/revoke").exists():
    time.sleep(0.05)
start = float(Path("/tmp/revoke").read_text())
with concurrent.futures.ThreadPoolExecutor(2) as pool:
    probes = [pool.submit(observe, stream) for stream in (idle, busy)]
    last_open = 0
    denied = False
    while time.monotonic() - start < 60:
        try:
            stream = connect(b"new")
        except TimeoutError:
            # After the last grant expires the gateway also drops the peer's
            # TCP stack. Its SYN receives no reply.
            stream = None
        if stream is None:
            denied = True
            if all(p.done() for p in probes):
                break
        else:
            assert not denied, "access resumed after denial"
            stream.close()
            last_open = time.monotonic() - start
        print("last successful open", last_open, flush=True)
        time.sleep(1)
    assert denied and last_open < 60
    print(
        json.dumps(
            dict(
                idle=probes[0].result(), busy=probes[1].result(), last_open_s=last_open
            )
        )
    )
