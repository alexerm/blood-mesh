'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const https = require('node:https');
const crypto = require('node:crypto');
const { execFileSync } = require('node:child_process');
const { main, cleanup, request } = require('./index.js');

test('policy exchange checks the leaf before sending any HTTP bytes', async t => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'mesh-policy-'));
  t.after(() => fs.rmSync(tmp, { recursive: true, force: true }));
  execFileSync('openssl', ['req', '-new', '-x509', '-newkey', 'ec', '-pkeyopt',
    'ec_paramgen_curve:secp384r1', '-sha384', '-nodes', '-days', '1',
    '-subj', '/CN=Enrollment', '-addext', 'subjectAltName=IP:127.0.0.1',
    '-keyout', 'key.pem', '-out', 'cert.pem'], { cwd: tmp, stdio: 'ignore' });
  const cert = fs.readFileSync(path.join(tmp, 'cert.pem'));
  const pin = crypto.createHash('sha256').update(new crypto.X509Certificate(cert).raw).digest('hex');
  const seen = [];
  let bytes = 0;
  let ticket = crypto.randomBytes(148);
  const server = https.createServer({ cert, key: fs.readFileSync(path.join(tmp, 'key.pem')) }, (req, res) => {
    seen.push([req.method, req.url, req.headers['x-mesh-policy'], req.headers.authorization, req.socket.getProtocol()]);
    res.end(ticket);
  });
  server.on('secureConnection', socket => socket.on('data', chunk => { bytes += chunk.length; }));
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  t.after(() => server.close());
  const env = {
    RUNNER_TEMP: tmp, GITHUB_STATE: path.join(tmp, 'state'),
    ACTIONS_ID_TOKEN_REQUEST_URL: 'https://github.example/oidc',
    ACTIONS_ID_TOKEN_REQUEST_TOKEN: 'runner-token',
    INPUT_BROKER_URL: 'https://127.0.0.1:' + server.address().port,
    INPUT_POLICY: 'backend-tests', INPUT_AUDIENCE: 'ci',
    INPUT_MESH_PATH: '/trusted/mesh', INPUT_SERVER: '192.0.2.1:51820',
    INPUT_DEVICE_NAME: 'job-123', INPUT_TARGET_HOST: '10.77.0.2', INPUT_TARGET_PORT: '5432',
  };
  let joined = 0;
  let attempts = 0;
  const io = {
    platform: 'linux',
    request(url, options) {
      attempts++;
      if (url.hostname === 'github.example') return Buffer.from('{"value":"job-token"}');
      return request(url, options);
    },
    command(program, args) {
      if (args[0] !== 'join') return;
      assert.deepEqual(fs.readFileSync(args[3]), ticket);
      joined++;
    },
    start(program, args) { fs.writeFileSync(args[6], '999999999'); return 999999998; },
    async connect() { return true; },
    procExists() { return false; },
  };
  await assert.rejects(main({ ...env, INPUT_POLICY: 'bad\nname' }, io), /Invalid action inputs/);
  await assert.rejects(main({ ...env, 'INPUT_CERT-SHA256': 'wrong' }, io), /Invalid action inputs/);
  assert.equal(attempts, 0);
  await assert.rejects(main(env, io), /Ticket broker request failed/);
  await assert.rejects(main({ ...env, 'INPUT_CERT-SHA256': '0'.repeat(64) }, io), /Ticket broker request failed/);
  assert.equal(bytes, 0);
  assert.equal(joined, 0);
  env['INPUT_CERT-SHA256'] = pin;
  await main(env, io);
  assert.deepEqual(seen, [['POST', '/v1/join', 'backend-tests', 'Bearer job-token', 'TLSv1.3']]);
  assert.equal(joined, 1);
  const dir = fs.readFileSync(env.GITHUB_STATE, 'utf8').split('\n').filter(line => line.startsWith('dir=')).at(-1).slice(4);
  await cleanup(dir, io);
  assert.deepEqual(seen[1], ['POST', '/v1/leave', 'backend-tests',
    'Bearer ' + crypto.createHash('sha256').update(ticket).digest('hex'), 'TLSv1.3']);
  ticket = ticket.subarray(0, 147);
  await assert.rejects(main(env, io), /invalid ticket/);
  assert.equal(joined, 1);
});