# /// script
# requires-python = ">=3.10"
# dependencies = ["pillow", "zxing-cpp"]
# ///
"""Exercise a one-phone QR invitation with the installed owner CLI and Android JVM client."""
import os
from pathlib import Path
import socket
import subprocess
import tempfile
import time
from contextlib import contextmanager

from PIL import Image
import zxingcpp


def port(kind):
    with socket.socket(type=kind) as sock:
        sock.bind(('127.0.0.1', 0))
        return sock.getsockname()[1]


def verify(home):
    cli = str(Path(os.environ['MESH_CLI']).resolve())
    env = dict(os.environ, MESH_HOME=str(home))
    udp, tcp = port(socket.SOCK_DGRAM), port(socket.SOCK_STREAM)

    @contextmanager
    def start(ready, *args):
        process = subprocess.Popen([cli, *args], env=env, cwd=home)
        try:
            deadline = time.monotonic() + 15
            while not ready():
                if process.poll() is not None or time.monotonic() >= deadline:
                    raise RuntimeError(f'{args[0]} startup failed')
                time.sleep(.1)
            yield
        finally:
            process.terminate()
            process.wait(timeout=10)

    def listening():
        with socket.socket() as sock:
            sock.settimeout(.3)
            return sock.connect_ex(('127.0.0.1', tcp)) == 0

    with start((home/'endpoint').exists, 'setup', '--foreground', '--port', str(udp)):
        subprocess.run([cli, 'invite', 'phone', '--count', '1', '--qr',
                        '--url', f'https://127.0.0.1:{tcp}', '--output', home/'batch'],
                       cwd=home, env=env, timeout=30, check=True)
        with Image.open(home/'batch/phone.png') as image:
            text = zxingcpp.read_barcode(image).text
        assert text == (home/'batch/phone.enroll').read_text().strip()
        private = home/'decoded.enroll'
        private.write_text(text)
        with start(listening, 'enrollment', 'serve', '--bind', '127.0.0.1'):
            subprocess.run(['gradle', 'testDebugUnitTest', '--rerun', '-x', 'buildEngine'],
                           cwd=Path(__file__).resolve().parent, timeout=90, check=True,
                           env=dict(os.environ, MESH_POLICY_INVITE=str(private)))


if __name__ == '__main__':
    with tempfile.TemporaryDirectory() as work:
        verify(Path(work))
