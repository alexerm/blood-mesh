#!/usr/bin/env -S uv run
# /// script
# requires-python = ">=3.10"
# dependencies = ["qrcode[pil]==8.2"]
# ///
"""Create a private QR invitation from a coordinator address and ticket."""

import argparse
import base64
import ipaddress
import os
from pathlib import Path

import qrcode

TICKET_BYTES = 144


def invitation(address: str, ticket: bytes) -> str:
    host, separator, port = address.partition(":")
    try:
        ipaddress.IPv4Address(host)
    except ipaddress.AddressValueError as exc:
        raise ValueError("address must be an IPv4 address and port") from exc
    if not separator or not port.isascii() or not port.isdecimal() or not 1 <= int(port) <= 65535:
        raise ValueError("port must be a number from 1 to 65535")
    if len(ticket) != TICKET_BYTES:
        raise ValueError(f"ticket must contain exactly {TICKET_BYTES} bytes")
    encoded = base64.urlsafe_b64encode(ticket).rstrip(b"=").decode("ascii")
    return f"bloodmesh:v1:{host}:{port}:{encoded}"


def main() -> None:
    import sys
    if len(sys.argv) == 3 and sys.argv[1] == '--batch':
        for path in Path(sys.argv[2]).glob('*.enroll'):
            image = qrcode.make(path.read_text().strip())
            with path.with_suffix('.png').open('xb') as f:
                image.save(f, format='PNG')
        return
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("address", help="coordinator IPv4:port")
    parser.add_argument("ticket", type=Path, help="ticket file from mesh ticket")
    parser.add_argument("output", type=Path, help="new PNG file")
    args = parser.parse_args()
    try:
        with args.ticket.open("rb") as source:
            payload = invitation(args.address, source.read(TICKET_BYTES + 1))
        image = qrcode.make(payload)
        fd = os.open(args.output, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            with os.fdopen(fd, "wb") as output:
                image.save(output, format="PNG")
        except BaseException:
            args.output.unlink(missing_ok=True)
            raise
    except (OSError, ValueError) as exc:
        parser.exit(1, f"invite: {exc}\n")


if __name__ == "__main__":
    main()
