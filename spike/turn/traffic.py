"""Drive two persistent, unprivileged Mesh peers across successive transport changes."""

from contextlib import ExitStack
import errno
from pathlib import Path
import os
import secrets
import select
import statistics
import socket
import struct
import subprocess
import sys
import time


def packet(src, dst):
    payload = secrets.token_bytes(1200)
    udp = struct.pack("!HHHH", 45000, 45001, len(payload) + 8, 0) + payload
    header = struct.pack(
        "!BBHHHBBH4s4s", 69, 0, len(udp) + 20, secrets.randbits(16), 0, 64, 17, 0, src, dst
    )
    total = sum(struct.unpack("!10H", header))
    while total > 65535:
        total = (total & 65535) + (total >> 16)
    return header[:10] + struct.pack("!H", 65535 - total) + header[12:] + udp


def exchange(sender, receiver, processes):
    source, src = sender
    target, dst = receiver
    expected = packet(src, dst)
    deadline = time.monotonic() + 6
    while (remaining := deadline - time.monotonic()) > 0:
        if any(proc.poll() is not None for proc in processes):
            raise RuntimeError("mesh up-static exited")
        source.settimeout(min(0.15, remaining))
        try:
            source.send(expected)
            target.settimeout(min(0.15, max(0.001, deadline - time.monotonic())))
            if target.recv(2048) == expected:
                return
        except TimeoutError:
            continue
    raise TimeoutError(f"no matching datagram from {socket.inet_ntoa(src)} to {socket.inet_ntoa(dst)}")


def measure(peers):
    (source, src), (target, dst) = peers
    forward = packet(src, dst)
    reverse = packet(dst, src)
    samples = []
    for i in range(220):
        start = time.perf_counter_ns()
        for tx, rx, data in ((source, target, forward), (target, source, reverse)):
            tx.send(data)
            if rx.recv(2048) != data:
                raise RuntimeError("RTT payload mismatch")
        if i >= 20:
            samples.append((time.perf_counter_ns() - start) / 1000)

    # Keep a bounded window in flight. Count only distinct delivered payloads.
    sent = received = expired = 0
    pending = {}
    source.setblocking(False)
    target.setblocking(False)
    start = time.monotonic()
    until = start + 1.5
    try:
        while (now := time.monotonic()) < until or pending:
            while pending and now - next(iter(pending.values())) > 0.02:
                pending.pop(next(iter(pending)))
                expired += 1
            while now < until and len(pending) < 4:
                data = forward[:-8] + sent.to_bytes(8, "big")
                try:
                    source.send(data)
                except OSError as exc:
                    if exc.errno not in (errno.ENOBUFS, errno.EAGAIN):
                        raise
                    break
                pending[data] = now
                sent += 1
            if not pending:
                continue
            if select.select([target], [], [], 0.002)[0]:
                while True:
                    try:
                        data = target.recv(2048)
                    except BlockingIOError:
                        break
                    if pending.pop(data, None) is not None:
                        received += 1
    finally:
        source.settimeout(0.15)
        target.settimeout(0.15)
    duration = time.monotonic() - start
    if received + expired != sent or not received:
        raise RuntimeError("invalid delivery counts")
    print(f"Mbps={received * 9600 / duration / 1e6:.2f} RTT_us={statistics.median(samples):.1f} "
          f"p95_us={sorted(samples)[189]:.1f} expired={expired}/{sent}", file=sys.stderr)


def stop(proc):
    proc.terminate()
    try:
        proc.wait(timeout=2)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait()


def main(core, root, port0, port1):
    peers = []
    processes = []
    with ExitStack() as stack:
        for index, port in enumerate((port0, port1)):
            device = Path(root) / f"runner-{index}"
            identity = subprocess.check_output([core, "identity", device], text=True, timeout=3)
            ip, name = identity.split()
            if name != device.name:
                raise RuntimeError("unexpected signed device name")
            local, child = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
            stack.enter_context(local)
            with child:
                cmd = [core, "up-static", device, f"127.0.0.1:{port}", f"fd:{child.fileno()}"]
                proc = subprocess.Popen(cmd, pass_fds=(child.fileno(),), stdout=subprocess.DEVNULL)
                stack.callback(stop, proc)
            processes.append(proc)
            peers.append((local, socket.inet_pton(socket.AF_INET, ip)))

        for command in sys.stdin:
            if command.strip() != "exchange":
                raise ValueError("expected exchange")
            exchange(peers[0], peers[1], processes)
            exchange(peers[1], peers[0], processes)
            if os.environ.get("MESH_TURN_BENCH") == "1":
                measure(peers)
            print("ok", flush=True)


if __name__ == "__main__":
    main(*sys.argv[1:])