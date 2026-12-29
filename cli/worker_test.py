import json
import sys

from pathlib import Path
import subprocess as sp
import tempfile
import unittest
from unittest.mock import patch

import worker


class WorkerTests(unittest.TestCase):
    def test_isolation_rejects_host(self):
        with (
            patch.object(worker.sys, "platform", "darwin"),
            self.assertRaises(RuntimeError),
        ):
            with worker.isolated():
                self.fail("unexpected host launch")

    def test_replacement_does_not_change_executed_profile(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            (d / "apps.json").write_bytes(b"selected")
            (d / "apps.json.sig").write_bytes(b"signature")
            with worker.snapshot(d) as path:
                (d / "apps.json").write_bytes(b"replacement")
                self.assertEqual(path.read_bytes(), b"selected")
                self.assertEqual(Path(str(path) + ".sig").read_bytes(), b"signature")

    def test_no_confirmation_on_gateway_failure(self):
        with patch.object(sp, "run", return_value=sp.CompletedProcess([], 97, "000")):
            info = worker.probe(
                "localhost",
                "https://app.test",
                [dict(Host="app.test", Port=443, Expiry=9999999999, Service="web")],
            )
            self.assertEqual(info["grant"], "locally-unexpired")
            self.assertEqual(info["authorization"], "unconfirmed")

    def test_rejects_browser_bypass(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            (d / "playwright.config.js").write_text(
                "module.exports={use:{launchOptions:{args:['--ignore-certificate-errors']}}}"
            )
            with worker.browser(["playwright", "test"], "127.0.0.1:1234", d) as cmd:
                self.assertNotEqual(
                    sp.run(["node", cmd[-1]], capture_output=True).returncode, 0
                )

    def test_rejects_project_proxy_and_tls_overrides(self):
        for setting in (
            "contextOptions:{ignoreHTTPSErrors:true}",
            "launchOptions:{proxy:{server:'http://localhost'}}",
            "launchOptions:{args:['--no-proxy-server']}",
        ):
            with self.subTest(setting=setting), tempfile.TemporaryDirectory() as tmp:
                d = Path(tmp)
                (d / "playwright.config.js").write_text(
                    "module.exports={projects:[{use:{" + setting + "}}]}"
                )
                with worker.browser(["playwright", "test"], "127.0.0.1:1234", d) as cmd:
                    self.assertNotEqual(
                        sp.run(["node", cmd[-1]], capture_output=True).returncode, 0
                    )

    def test_preflight_does_not_read_profile(self):
        from contextlib import nullcontext

        with (
            patch.object(worker, "isolated", return_value=nullcontext()),
            patch.object(worker, "snapshot", side_effect=AssertionError),
        ):
            self.assertEqual(
                worker.main(["run", "--check-runtime"], None, None, None), 0
            )

    def test_denies_wrong_device_and_subject(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            (d / "apps.json").write_text(
                json.dumps(
                    dict(Subject="dev", Peer="b" * 64, Apps=[dict(Expiry=9999999999)])
                )
            )
            with patch.object(sp, "check_output", return_value=b"a" * 128):
                with self.assertRaises(ValueError):
                    worker.profile(d, "core", "dev", d / "apps.json")
            with patch.object(sp, "check_output", return_value=b"a" * 64 + b"b" * 64):
                with self.assertRaises(ValueError):
                    worker.profile(d, "core", "admin", d / "apps.json")
                self.assertEqual(
                    worker.profile(d, "core", "dev", d / "apps.json")["Subject"], "dev"
                )

    def test_redirect_is_status_only(self):
        with patch.object(
            sp, "run", return_value=sp.CompletedProcess([], 0, "302")
        ) as call:
            info = worker.probe(
                "127.0.0.1:8000",
                "https://u:secret@app.test/a?token=other",
                [dict(Host="app.test", Port=443, Expiry=9999999999, Service="web")],
            )
            self.assertEqual(info["http"], 302)
            self.assertEqual(info["authorization"], "confirmed")
            self.assertNotIn("AWS_PROFILE", call.call_args.kwargs["env"])
            for value in ("secret", "token", "other", "/a?"):
                self.assertNotIn(value, repr((call.call_args, info)))

    def test_missing_grant_never_dials(self):
        with patch.object(sp, "run", side_effect=AssertionError):
            self.assertEqual(
                worker.probe("localhost", "https://app.test", [])["grant"], "denied"
            )
            self.assertEqual(
                worker.probe("localhost", "https://app.test", [], ["test"])["dns"],
                "protected",
            )

    def test_managed_command_receives_proxy_and_returns_exit_status(self):
        from contextlib import nullcontext
        import sys

        with (
            patch.object(worker, "profile", return_value={"Subject": "dev"}),
            patch.object(worker, "isolated", return_value=nullcontext()),
            patch.object(worker, "snapshot", return_value=nullcontext()),
            patch.object(
                worker,
                "proxy",
                return_value=nullcontext(
                    ("127.0.0.1:1234", unittest.mock.Mock(poll=lambda: None))
                ),
            ),
            patch.object(worker.signal, "signal"),
        ):
            code = worker.main(
                [
                    "run",
                    "--as",
                    "dev",
                    "--",
                    sys.executable,
                    "-c",
                    "import os; assert os.environ['ALL_PROXY']=='socks5h://127.0.0.1:1234'; raise SystemExit(42)",
                ],
                None,
                None,
                None,
            )
        self.assertEqual(code, 42)

    def test_helper_loss_terminates_command_and_descendant(self):
        import socket
        import sys
        import os

        with (
            tempfile.TemporaryDirectory() as tmp,
            socket.socket(socket.AF_UNIX) as server,
        ):
            endpoint = str(Path(tmp) / "socket")
            server.bind(endpoint)
            server.listen()
            server.settimeout(4)

            class Helper:
                def poll(self):
                    self.sock, _ = server.accept()
                    return 1

            helper = Helper()
            command = [
                sys.executable,
                "-c",
                """
import subprocess, sys
subprocess.run([sys.executable, '-c', '''
import socket, sys, time
s=socket.socket(socket.AF_UNIX)
s.connect(sys.argv[1])
time.sleep(30)
''', sys.argv[1]])
""",
                endpoint,
            ]
            with self.assertRaises(RuntimeError):
                worker.supervise(command, os.environ, helper)
            with helper.sock:
                helper.sock.settimeout(2)
                self.assertEqual(helper.sock.recv(1), b"")

    @unittest.skipUnless(sys.platform == "linux", "Linux child subreaper")
    def test_detached_grandchild_reaped_on_exit_and_proxy_loss(self):
        import os
        import signal
        import socket
        import sys

        for lost in (True, False):
            with (
                self.subTest(lost=lost),
                tempfile.TemporaryDirectory() as tmp,
                socket.socket(socket.AF_UNIX) as server,
            ):
                endpoint = str(Path(tmp) / "ready")
                server.bind(endpoint)
                server.listen()
                server.settimeout(4)

                class Helper:
                    sock = None

                    def poll(self):
                        if self.sock is None:
                            self.sock, _ = server.accept()
                            self.pid = int(self.sock.recv(32))
                        return 1 if lost else None

                helper = Helper()
                command = [
                    sys.executable,
                    "-c",
                    """
import subprocess, sys
p = subprocess.Popen([sys.executable, '-c', '''
import socket, sys, os, time
s=socket.socket(socket.AF_UNIX)
s.connect(sys.argv[1])
s.sendall(str(os.getpid()).encode())
time.sleep(20)
''', sys.argv[1]], start_new_session=True)
if sys.argv[2] == "True":
    p.wait()
""",
                    endpoint,
                    str(lost),
                ]
                try:
                    if lost:
                        with self.assertRaises(RuntimeError):
                            worker.supervise(command, os.environ, helper)
                    else:
                        self.assertEqual(
                            worker.supervise(command, os.environ, helper), 0
                        )
                    with self.assertRaises(ProcessLookupError):
                        os.kill(helper.pid, 0)
                finally:
                    if helper.sock:
                        helper.sock.close()
                        try:
                            os.kill(helper.pid, signal.SIGKILL)
                        except ProcessLookupError:
                            pass

    def test_worker_drops_gateway_credentials(self):
        env = worker.job_environment(
            {
                "AWS_PROFILE": "admin",
                "AWS_SECRET_ACCESS_KEY": "secret",
                "SSH_AUTH_SOCK": "/tmp/key",
                "PATH": "/bin",
                "ACTIONS_ID_TOKEN_REQUEST_TOKEN": "token",
            }
        )
        self.assertEqual(env, {"PATH": "/bin"})

    def test_browser_options(self):
        with tempfile.TemporaryDirectory() as tmp:
            with worker.browser(
                ["playwright", "test"], "127.0.0.1:1234", Path(tmp)
            ) as cmd:
                data = json.loads(
                    sp.check_output(
                        [
                            "node",
                            "-p",
                            "JSON.stringify(require(process.argv[1]))",
                            cmd[-1],
                        ]
                    )
                )
                self.assertEqual(
                    data["use"]["proxy"]["server"], "socks5://127.0.0.1:1234"
                )
                self.assertIn("--disable-quic", data["use"]["launchOptions"]["args"])
            self.assertFalse(Path(cmd[-1]).exists())


if __name__ == "__main__":
    unittest.main()
