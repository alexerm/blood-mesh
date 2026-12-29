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
