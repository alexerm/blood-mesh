import json

from pathlib import Path
import subprocess as sp
import tempfile
import unittest
from unittest.mock import patch

import worker


class WorkerTests(unittest.TestCase):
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
                    worker.profile(d, "core", "dev")
            with patch.object(sp, "check_output", return_value=b"a" * 64 + b"b" * 64):
                with self.assertRaises(ValueError):
                    worker.profile(d, "core", "admin")
                self.assertEqual(worker.profile(d, "core", "dev")["Subject"], "dev")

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
            for value in ("secret", "token", "other", "/a?"):
                self.assertNotIn(value, repr((call.call_args, info)))

    def test_missing_grant_never_dials(self):
        with patch.object(sp, "run", side_effect=AssertionError):
            self.assertEqual(
                worker.probe("localhost", "https://app.test", [])["grant"], "denied"
            )

    def test_managed_command_receives_proxy_and_returns_exit_status(self):
        from contextlib import nullcontext
        import sys

        with (
            patch.object(worker, "profile", return_value={"Subject": "dev"}),
            patch.object(worker, "proxy", return_value=nullcontext("127.0.0.1:1234")),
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

    def test_worker_drops_gateway_credentials(self):
        env = worker.job_environment({"AWS_PROFILE":"admin", "AWS_SECRET_ACCESS_KEY":"secret",
                                      "SSH_AUTH_SOCK":"/tmp/key","PATH":"/bin",
                                      "ACTIONS_ID_TOKEN_REQUEST_TOKEN":"token"})
        self.assertEqual(env, {"PATH":"/bin"})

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
