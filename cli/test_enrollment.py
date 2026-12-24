"""Run against the installed CLI in an isolated, unprivileged network."""
import hashlib
import json
import os
from pathlib import Path
import socket
import subprocess as sp
import sys
import tempfile
import time
import unittest

MESH = Path(sys.argv.pop(1)).resolve()


def code(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()[:16]


class Enrollment(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.work = Path(tmp.name)
        self.owner = self.work / 'owner'
        self.phone = self.work / 'phone'
        self.card = self.work / 'phone.card'
        self.profile = self.work / 'phone.bloodmesh'

    def run_mesh(self, home, *args, reject=False, background=False):
        proc = sp.Popen([MESH, *args], cwd=self.work, text=True,
                        env=dict(os.environ, MESH_HOME=str(home)),
                        stdin=sp.DEVNULL, stdout=None if background else sp.PIPE,
                        stderr=None if background else sp.PIPE, start_new_session=True)
        if background:
            self.addCleanup(self.stop, proc)
            return proc
        out, err = proc.communicate(timeout=15)
        self.assertEqual(proc.returncode == 0, not reject, (args, out, err))
        return out

    def stop(self, proc):
        if proc.poll() is None:
            import signal
            os.killpg(proc.pid, signal.SIGTERM)
            proc.wait(timeout=8)

    def eventually(self, proc, check):
        deadline = time.monotonic() + 15
        while not check():
            self.assertIsNone(proc.poll())
            self.assertLess(time.monotonic(), deadline)
            time.sleep(.15)

    def test_permanent(self):
        run = self.run_mesh
        run(self.phone, 'request', self.card)
        self.assertEqual(len(self.card.read_bytes()), 129)
        self.assertEqual(run(self.phone, 'skill'), Path(__file__).with_name('SKILL.md').read_text())
        with socket.socket(type=socket.SOCK_DGRAM) as sock:
            sock.bind(('127.0.0.1', 0))
            port = str(sock.getsockname()[1])
        server = run(self.owner, 'setup', '--foreground', '--address', '127.0.0.1',
                     '--port', port, background=True)
        self.eventually(server, lambda: (self.owner/'endpoint').exists())
        args = ['invite', 'phone', '--card', self.card, '--verify']
        run(self.owner, *args, '0'*16, reject=True)
        run(self.owner, *args, code(self.card))
        run(self.owner, *args, code(self.card), '--output', 'duplicate.bloodmesh', reject=True)
        run(self.phone, 'connect', self.profile, '--verify', '0'*16, reject=True)
        other = self.work/'other'
        run(other, 'request', 'other.card')
        run(other, 'connect', self.profile, '--verify', code(self.profile), reject=True)
        bad = self.work/'bad.bloodmesh'
        data = json.loads(self.profile.read_bytes())
        data['map'] = 'AAAA' + data['map'][4:]
        bad.write_text(json.dumps(data))
        run(self.phone, 'connect', bad, '--verify', code(bad), reject=True)
        self.assertFalse((self.phone/'device').exists())
        run(self.phone, 'connect', self.profile, '--verify', code(self.profile))
        run(self.phone, 'connect', self.profile, '--verify', code(self.profile), reject=True)
        device = self.phone/'device'
        self.assertFalse((device/'member').exists())
        self.assertEqual(run(self.phone, 'identity', device).split()[1], 'phone')
        proxy = ['proxy', '--listen', '127.0.0.1:0']
        def connected():
            p = sp.run([MESH, 'status', device, 'json'], capture_output=True)
            return p.returncode == 0 and json.loads(p.stdout)['server_connected']
        client = run(self.phone, *proxy, background=True)
        self.eventually(client, connected)
        self.assertTrue(json.loads(run(self.phone,'status','--json'))['server_connected'])
        self.assertIn('Connected',run(self.phone,'doctor'))
        self.stop(client)
        run(self.owner, 'invite', 'guest', '--guest', '1h')
        self.assertTrue((self.owner/'guest.guest.png').is_file())
        run(self.owner, 'remove', 'guest')
        client = run(self.phone, *proxy, background=True)
        self.eventually(client, connected)
        run(self.owner, 'invite', 'other', '--card', 'other.card', '--verify',
            code(self.work/'other.card'))
        run(other, 'connect', 'other.bloodmesh', '--verify', code(self.work/'other.bloodmesh'))
        second = run(other, *proxy, background=True)
        def sees_phone(expected):
            p = sp.run([MESH, 'status', other/'device', 'json'], capture_output=True)
            if p.returncode:
                return False
            status = json.loads(p.stdout)
            return status['server_connected'] and any(
                peer['name'] == 'phone' for peer in status['peers']) == expected
        self.eventually(second, lambda: sees_phone(True))
        run(self.owner, 'remove', 'phone')
        self.eventually(second, lambda: sees_phone(False))
        self.eventually(server, lambda: not connected())
        run(self.owner, *args, code(self.card), '--output', 'replay.bloodmesh', reject=True)
        self.assertNotIn(' phone ', run(self.owner, 'list', self.owner/'admin'))


if __name__ == '__main__':
    unittest.main()
