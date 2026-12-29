const {test, expect} = require('@playwright/test');

test('isolated worker reaches its original HTTPS application', async ({page}) => {
  const {name, env} = require('/job/device/expect.json');
  const url = 'https://app.private.test/managed-' + name;
  const response = await page.goto(url);
  expect(response.status()).toBe(200);
  expect(page.url()).toBe(url);
  await expect(page.locator('body')).toHaveText(env);
});
