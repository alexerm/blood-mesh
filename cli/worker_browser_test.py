"""Run with PLAYWRIGHT_DIR pointing to a private npm prefix with @playwright/test."""

import os
from pathlib import Path
import socketserver
import subprocess as sp
import tempfile
import threading
import unittest

import worker


class Proxy(socketserver.StreamRequestHandler):
    def handle(self):
        self.connection.settimeout(8)
        if self.rfile.read(1) != b"\x05":
            return
        self.rfile.read(self.rfile.read(1)[0])
        self.wfile.write(b"\x05\x00")
        if self.rfile.read(4) != b"\x05\x01\x00\x03":
            return
        host = self.rfile.read(self.rfile.read(1)[0])
        self.rfile.read(2)
        if host != b"private-app.invalid":
            return
        self.wfile.write(b"\x05\x00\x00\x01" + bytes(6))
        if self.rfile.readline().startswith(b"GET / "):
            self.wfile.write(
                b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n"
                b"Content-Length: 9\r\nConnection: close\r\n\r\napp-proof"
            )


@unittest.skipUnless(os.getenv("PLAYWRIGHT_DIR"), "requires a Playwright installation")
class BrowserTest(unittest.TestCase):
    def test_browser_sends_domain_to_proxy(self):
        prefix = Path(os.environ["PLAYWRIGHT_DIR"]).resolve()
        with (
            tempfile.TemporaryDirectory(dir=prefix) as tmp,
            socketserver.ThreadingTCPServer(("127.0.0.1", 0), Proxy) as server,
        ):
            server.daemon_threads = True
            thread = threading.Thread(target=server.serve_forever)
            thread.start()
            self.addCleanup(thread.join)
            self.addCleanup(server.shutdown)
            cwd = Path(tmp)
            (cwd / "playwright.config.js").write_text("""
module.exports = {
  use: {launchOptions: {executablePath: process.env.CHROMIUM}},
  projects: [{name: 'linux', use: {browserName: 'chromium', viewport: {width: 800, height: 600}}}],
};
""")
            (cwd / "app.spec.js").write_text("""
const {test, expect} = require('@playwright/test');
test('private DNS', async ({page}) => {
  expect(page.viewportSize()).toEqual({width: 800, height: 600});
  await page.goto('http://private-app.invalid/');
  await expect(page.locator('body')).toContainText('app-proof');
});
""")
            with worker.browser(
                [str(prefix / "node_modules/.bin/playwright"), "test"],
                "127.0.0.1:" + str(server.server_address[1]),
                cwd,
            ) as cmd:
                sp.run(cmd, check=True, cwd=cwd, timeout=30)


if __name__ == "__main__":
    unittest.main()
