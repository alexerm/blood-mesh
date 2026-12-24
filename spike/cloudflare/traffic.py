"""Check a private IPv4 datagram through native mesh up without creating a TUN."""
from contextlib import ExitStack
from pathlib import Path
import secrets
import socket
import struct
import subprocess
import sys
import time

core, root, *clients = sys.argv[1:]
payload = secrets.token_bytes(1200)
peers = []
addresses = []
with ExitStack() as stack:
    for index, port in enumerate(clients):
        device = Path(root) / f"runner-{index}"
        if (device / "member").exists():
            mode = "up"
            record = (device / "member").read_bytes()
            offset = 33 + record[32]
            addresses.append(record[offset:offset+4][::-1])
        else:
            mode = "up-static"
            identity = subprocess.check_output([core, "identity", device], text=True, timeout=3)
            ip, name = identity.split()
            if name != device.name:
                raise RuntimeError("unexpected signed device name")
            addresses.append(socket.inet_pton(socket.AF_INET, ip))
        local, child = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
        stack.enter_context(local)
        with child:
            cmd = [core, mode, device, f"127.0.0.1:{port}", f"fd:{child.fileno()}"]
            proc = stack.enter_context(subprocess.Popen(cmd, pass_fds=(child.fileno(),),
                                                       stdout=subprocess.DEVNULL))
            stack.callback(proc.terminate)
        peers.append((local, proc))

    for direction in (0, 1):
        src, dst = addresses[direction], addresses[1-direction]
        udp = struct.pack("!HHHH", 45000, 45001, len(payload)+8, 0) + payload
        header = struct.pack("!BBHHHBBH4s4s", 69, 0, len(udp)+20, 1, 0, 64, 17, 0, src, dst)
        total = sum(struct.unpack("!10H", header))
        while total > 65535:
            total = (total & 65535) + (total >> 16)
        packet = header[:10] + struct.pack("!H", 65535-total) + header[12:] + udp
        sender = peers[direction][0]
        receiver = peers[1-direction][0]
        receiver.settimeout(0.15)
        deadline = time.monotonic() + 8
        while time.monotonic() < deadline:
            if any(p.poll() is not None for _, p in peers):
                raise RuntimeError("mesh up exited")
            sender.send(packet)
            try:
                received = receiver.recv(2048)
            except TimeoutError:
                continue
            if received == packet:
                break
        else:
            raise TimeoutError("no matching private datagram")
    print("Both native peers received the exact 1200-byte payload.")
