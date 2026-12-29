const {chromium} = require('playwright-core');
const [url, marker] = process.argv.slice(2);
(async () => {
  const browser = await chromium.launch({
    executablePath: '/usr/bin/chromium',
    proxy: {server: 'socks5://127.0.0.1:1080'},
    args: ['--disable-quic', '--dns-prefetch-disable', '--disable-features=DnsOverHttps',
      '--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1'],
  });
  try {
    const page = await browser.newPage();
    const response = await page.goto(url, {timeout: 10000});
    if (response.status() !== 200 || page.url() !== url ||
        (await page.locator('body').innerText()).trim() !== marker)
      throw new Error('unexpected destination, response status or backend marker');
  } finally {
    await browser.close();
  }
})().catch(err => { console.error(err.message); process.exitCode = 1; });
