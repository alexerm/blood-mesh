'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const { main, cleanup } = require('../action/index.js');

const root = process.env.ACTION_TEST_DIR;
if (!root) throw new Error('Set ACTION_TEST_DIR to a new empty directory');
let serial = 0;
function fixture() {
  const tmp = fs.mkdtempSync(path.join(root, `case-${++serial}-`));
  const state = path.join(tmp, 'state');
  fs.writeFileSync(state, '');
  const env = {
    RUNNER_TEMP: tmp, GITHUB_STATE: state,
    ACTIONS_ID_TOKEN_REQUEST_URL: 'https://github.example/oidc?api=1',
    ACTIONS_ID_TOKEN_REQUEST_TOKEN: 'github-secret',
    INPUT_BROKER_URL: 'https://broker.example', INPUT_AUDIENCE: 'audience /?',
    INPUT_MESH_PATH: '/trusted/mesh', INPUT_SERVER: '192.0.2.1:51820',
    INPUT_DEVICE_NAME: 'job-123', INPUT_TARGET_HOST: 'db.home.mesh', INPUT_TARGET_PORT: '5432',
  };
  const calls = [];
  const io = {
    platform: 'linux',
    async request(url, options) {
      calls.push(['request', url.toString(), options]);
      return url.hostname === 'github.example' ? Buffer.from('{"value":"oidc-secret"}') : Buffer.from([0, 255, 13, 10, 4]);
    },
    command(program, args) {
      calls.push(['command', program, args]);
      assert.equal(program, '/trusted/mesh');
      if (args[0] === 'status') return;
      assert.equal(args[0], 'join');
      assert.deepEqual(fs.readFileSync(args[3]), Buffer.from([0, 255, 13, 10, 4]));
      assert.equal(fs.statSync(args[3]).mode & 0o777, 0o600);
    },
    start(program, args) {
      calls.push(['start', program, args]);
      fs.writeFileSync(args[6], '999999999');
      return 999999998;
    },
    async connect(host, port) { calls.push(['connect', host, port]); return true; },
    async sleep() {},
  };
  return { env, io, calls, state };
}
test('accepts the hyphenated input keys emitted by Actions', async () => {
  const f = fixture();
  for (const key of Object.keys(f.env)) {
    if (!key.startsWith('INPUT_')) continue;
    const actual = 'INPUT_' + key.slice(6).replaceAll('_', '-');
    if (actual === key) continue;
    f.env[actual] = f.env[key];
    delete f.env[key];
  }
  await main(f.env, f.io);
  await cleanup(dir(f), f.io);
});

function dir(f) { return fs.readFileSync(f.state, 'utf8').split('\n').find(line => line.startsWith('dir='))?.slice(4); }

test('obtains OIDC with the audience, sends raw ticket to mesh, verifies TCP and cleans up', async () => {
  const f = fixture();
  await main(f.env, f.io);
  const requests = f.calls.filter(c => c[0] === 'request');
  assert.equal(new URL(requests[0][1]).searchParams.get('audience'), 'audience /?');
  assert.equal(requests[0][2].headers.Authorization, 'Bearer github-secret');
  assert.ok(requests[0][2].headers['User-Agent']);
  assert.equal(requests[0][2].headers.Accept, 'application/json');
  assert.equal(requests[1][1], 'https://broker.example/v1/join');
  assert.equal(requests[1][2].method, 'POST');
  assert.equal(requests[1][2].headers.Authorization, 'Bearer oidc-secret');
  const started = f.calls.find(c => c[0] === 'start');
  assert.equal(started[1], 'sudo');
  assert.deepEqual(started[2].slice(7), ['/trusted/mesh', 'up', path.join(dir(f), 'device'), '192.0.2.1:51820', 'mesh0']);
  assert.deepEqual(f.calls.at(-1), ['connect', 'db.home.mesh', 5432]);
  assert.equal(fs.existsSync(path.join(dir(f), 'ticket')), false);
  await cleanup(dir(f), f.io);
  assert.equal(fs.existsSync(dir(f)), false);
  await cleanup(dir(f), f.io);
});

test('installed keygen card matches app-id and survives a rejected join', { skip: !process.env.MESH_CLI }, () => {
  const d = fs.mkdtempSync(path.join(root, 'key-'));
  const invoke = (...args) => spawnSync(process.env.MESH_CLI, args, { encoding: 'utf8' });
  const card = invoke('keygen', d).stdout.trim();
  assert.match(card, /^[a-f0-9]{128}$/);
  assert.equal(invoke('app-id', d).stdout.trim(), card.slice(64));
  fs.writeFileSync(path.join(d, 'bad-ticket'), Buffer.alloc(147));
  assert.notEqual(invoke('join', d, '127.0.0.1:51820', path.join(d, 'bad-ticket'), 'test').status, 0);
  assert.equal(invoke('card', d).stdout.trim(), card);
  fs.rmSync(d, { recursive: true });
});

test('rejects shared execution before requesting a worker identity', async () => {
  const f = fixture();
  Object.assign(f.env, {INPUT_ROOTLESS: 'true', INPUT_POLICY: 'build',
    INPUT_TARGET_HOST: 'app.test.example', GITHUB_ENV: path.join(f.env.RUNNER_TEMP, 'env')});
  f.io.command = (_, args) => {
    assert.deepEqual(args, ['run', '--check-runtime']);
    throw new Error('shared runtime');
  };
  await assert.rejects(main(f.env, f.io), /shared runtime/);
  assert.deepEqual(f.calls, []);
});

for (const ready of [true, false]) test('rootless waits for gateway refresh, ready=' + ready, async () => {
  const f = fixture();
  f.env.INPUT_ROOTLESS = 'true';
  f.env.INPUT_POLICY = 'build';
  f.env.INPUT_TARGET_HOST = 'app.test.example';
  f.env.INPUT_TARGET_PORT = '443';
  f.env.GITHUB_ENV = path.join(f.env.RUNNER_TEMP, 'env');
  const profile = Buffer.from('signed bytes');
  const signature = Buffer.from('signature');
  f.io.keygen = (mesh, data) => {
    fs.mkdirSync(data);
    return 'aa'.repeat(32) + 'bb'.repeat(32);
  };
  const request = f.io.request;
  f.io.request = async (url, opts) => {
    if (url.pathname !== '/v1/join') return request(url, opts);
    assert.equal(opts.headers['X-Mesh-Apps'], 'bb'.repeat(32));
    return Buffer.from(JSON.stringify({ticket: Buffer.alloc(144).toString('base64'),
      profile: profile.toString('base64'), signature: signature.toString('base64')}));
  };
  f.io.start = () => assert.fail('unexpected privileged launcher');
  const calls = [];
  let clock = 0;
  f.io.now = () => clock;
  f.io.sleep = async ms => { clock += ms; };
  f.env.INPUT_TIMEOUT_SECONDS = '12';
  f.io.command = (program, args, home, budget) => {
    assert.equal(program, '/trusted/mesh');
    calls.push(args[0]);
    if (args[0] === 'explain') {
      assert.equal(home, dir(f));
      assert.ok(budget > 0 && budget <= 12000 - clock);
      if (!ready || clock < 10000) throw new Error('not ready');
      assert.equal(args[1], 'https://app.test.example:443');
      assert.deepEqual(fs.readFileSync(path.join(home, 'device/apps.json')), profile);
      assert.deepEqual(fs.readFileSync(path.join(home, 'device/apps.json.sig')), signature);
    }
  };
  if (!ready) {
    await assert.rejects(main(f.env, f.io), /before the timeout/);
    assert.equal(clock, 12000);
    assert.ok(!fs.existsSync(f.env.GITHUB_ENV));
    assert.ok(!fs.existsSync(dir(f)));
    return;
  }
  await main(f.env, f.io);
  assert.deepEqual(calls.slice(0, 2), ['run', 'join']);
  assert.ok(calls.length > 3 && calls.slice(2).every(op => op === 'explain'));
  assert.ok(clock >= 10000 && clock < 12000);
  assert.equal(fs.readFileSync(f.env.GITHUB_ENV, 'utf8'), 'MESH_HOME=' + dir(f) + '\n');
  await cleanup(dir(f), f.io);
  assert.ok(!fs.existsSync(dir(f)));
});

for (const stage of ['oidc', 'broker', 'join', 'start', 'reachability']) {
  test(`cleans up after ${stage} fails`, async () => {
    const f = fixture();
    const original = f.io.request;
    if (stage === 'oidc' || stage === 'broker') f.io.request = async (url, opts) => {
      if ((url.hostname === 'github.example') === (stage === 'oidc')) throw new Error('secret response');
      return original(url, opts);
    };
    if (stage === 'join') f.io.command = () => { throw new Error('secret ticket'); };
    if (stage === 'start') f.io.start = () => { throw new Error('start failed'); };
    if (stage === 'reachability') f.io.connect = () => { throw new Error('probe failed'); };
    await assert.rejects(main(f.env, f.io), error => !error.message.includes('secret'));
    assert.equal(fs.existsSync(dir(f)), false);
  });
}

test('rejects insecure broker and missing OIDC before any network call', async () => {
  for (const change of [{ INPUT_BROKER_URL: 'http://broker.example' }, { ACTIONS_ID_TOKEN_REQUEST_TOKEN: '' }]) {
    const f = fixture(); Object.assign(f.env, change);
    await assert.rejects(main(f.env, f.io));
    assert.equal(f.calls.length, 0);
    assert.match(fs.readFileSync(f.state, 'utf8'), /^post=true\n/);
  }
});

test('post without setup state does not run setup again', () => {
  const child = spawnSync(process.execPath, [path.join(__dirname, '../action/index.js')], {
    env: { STATE_post: 'true' }, encoding: 'utf8',
  });
  assert.equal(child.status, 0);
  assert.equal(child.stderr, '');
});

test('times out when the target never accepts a connection and removes state', async () => {
  const f = fixture();
  f.env.INPUT_TIMEOUT_SECONDS = '1';
  f.io.connect = async () => false;
  f.io.sleep = ms => new Promise(resolve => setTimeout(resolve, ms));
  await assert.rejects(main(f.env, f.io), /not reachable/);
  assert.equal(fs.existsSync(dir(f)), false);
});

test('rejects an empty ticket and malformed OIDC response', async () => {
  for (const result of ['oidc', 'ticket']) {
    const f = fixture();
    f.io.request = async url => url.hostname === 'github.example'
      ? Buffer.from(result === 'oidc' ? '{}' : '{"value":"valid"}') : Buffer.alloc(0);
    await assert.rejects(main(f.env, f.io));
    assert.equal(fs.existsSync(dir(f)), false);
  }
});

test('refuses to signal an unrelated live process and preserves the state for investigation', async () => {
  const f = fixture();
  const work = fs.mkdtempSync(path.join(f.env.RUNNER_TEMP, 'blood-mesh-'));
  fs.writeFileSync(path.join(work, 'pid'), String(process.pid));
  f.io.procExists = () => true;
  f.io.readProc = () => Buffer.from('unrelated\0process\0');
  await assert.rejects(cleanup(work, f.io), /identity changed/);
  assert.equal(fs.existsSync(work), true);
});

test('signals the matching mesh process and waits for it to stop', async () => {
  const f = fixture();
  const work = fs.mkdtempSync(path.join(f.env.RUNNER_TEMP, 'blood-mesh-'));
  fs.writeFileSync(path.join(work, 'pid'), '12345');
  let alive = true;
  f.io.procExists = () => alive;
  f.io.readProc = () => Buffer.from(`/trusted/mesh\0up\0${path.join(work, 'device')}\0`);
  f.io.command = (program, args) => {
    assert.equal(program, 'sudo');
    assert.deepEqual(args, ['-n', '--', 'kill', '-TERM', '12345']);
    alive = false;
  };
  await cleanup(work, f.io);
  assert.equal(fs.existsSync(work), false);
});
