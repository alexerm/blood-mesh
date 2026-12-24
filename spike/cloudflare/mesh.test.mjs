import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { createSocket } from 'node:dgram';
import { once } from 'node:events';
import { copyFile, mkdtemp, readFile, rm } from 'node:fs/promises';
import { isIPv4 } from 'node:net';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import { bridge } from './bridge.mjs';
import { startRelay } from './local.mjs';

const core = resolve(process.env.MESH_CORE || fileURLToPath(new URL('../../.blood/mesh-core', import.meta.url)));
const execute = promisify(execFile);

async function availablePort() {
  const socket = createSocket('udp4');
  socket.bind(0, '127.0.0.1');
  await once(socket, 'listening');
  const { port } = socket.address();
  await new Promise(done => socket.close(done));
  return port;
}

async function startCoordinator(dir, port, signal, cleanup) {
  const proc = execFile(core, ['server', dir, String(port)], { signal, timeout: 40_000 });
  const closed = new Promise(done => proc.once('close', done));
  cleanup.push(async () => {
    proc.kill();
    await closed;
  });
  const ready = AbortSignal.any([signal, AbortSignal.timeout(5_000)]);
  let output = '';
  let errors = '';
  proc.stderr.on('data', chunk => { errors += chunk; });
  proc.stdout.on('data', chunk => { output += chunk; });
  await new Promise((accept, reject) => {
    proc.once('error', reject);
    proc.once('close', code => reject(new Error(`coordinator stopped (${code}): ${errors}`)));
    ready.addEventListener('abort', () => reject(ready.reason), { once: true });
    proc.stdout.on('data', () => {
      if (output.includes('server ready, map version ')) accept();
    });
  });
}

test('native ticket joins share one outbound coordinator bridge', { timeout: 35_000 }, async t => {
  const count = Number(process.env.MESH_CLIENTS || 2);
  assert.ok(Number.isInteger(count) && count >= 2 && count <= 100);
  const root = await mkdtemp(join(tmpdir(), 'mesh-relay-'));
  const cleanup = [() => rm(root, { recursive: true, force: true })];
  t.after(async () => {
    const failures = [];
    for (const close of cleanup.reverse()) {
      try { await close(); } catch (error) { failures.push(error); }
    }
    if (failures.length) throw new AggregateError(failures, 'relay test cleanup');
  });
  const run = async (...args) => (await execute(core, args, { signal: t.signal, timeout: 15_000 })).stdout.trim();
  const server = join(root, 'server');
  const admin = join(root, 'admin');
  const card = await run('keygen', server);
  await run('init', admin, 'spike', card);
  await run('ticket', admin, 'batch', '5m', '60s', 'main');
  const files = ['admin.pub', 'network.map'];
  await Promise.all(files.map(file => copyFile(join(admin, file), join(server, file))));
  const serverPort = await availablePort();
  await startCoordinator(server, serverPort, t.signal, cleanup);

  const relay = await startRelay();
  cleanup.push(() => relay.close());
  const { url, ca, client, owner } = relay;
  const coordinator = await bridge({url, ca, token:owner, serverPort});
  cleanup.push(() => coordinator.close());
  const links = [];
  cleanup.push(() => Promise.all(links.map(link => link.close())));
  const start = performance.now();
  const addresses = new Set();
  async function enroll(index) {
    const link = await bridge({url, ca, token:client});
    links[index] = link;
    const { port } = link;
    const name = `runner-${index}`;
    const device = join(root, name);
    const result = await run('join', device, `127.0.0.1:${port}`, join(admin, 'batch.ticket'), name);
    // Ticket joins store signed member records, outside the permanent identity list.
    const member = await readFile(join(device, 'member'));
    const end = 33 + member[32];
    assert.equal(member.toString('ascii', 33, end), name);
    const ip = [...member.subarray(end, end + 4)].reverse().join('.');
    assert.ok(isIPv4(ip));
    assert.equal(result, `${name} is ${ip}`);
    for (const file of files) {
      assert.deepEqual(await readFile(join(device, file)), await readFile(join(admin, file)));
    }
    assert.ok(link.stats.sent && link.stats.received);
    addresses.add(ip);
  }
  for (let i = 0; i < count; i += 8) {
    const results = await Promise.allSettled(Array.from({length:Math.min(count-i,8)}, (_,j) => enroll(i+j)));
    for (const result of results) if (result.status === 'rejected') throw result.reason;
  }
  assert.equal(addresses.size, count);
  assert.equal(new Set([serverPort, ...links.map(link => link.port)]).size, count + 1);
  t.diagnostic(`${count} joins completed in ${Math.round(performance.now() - start)} ms`);
  const traffic = fileURLToPath(new URL('./traffic.py', import.meta.url));
  const pair = links.slice(0, 2);
  const proof = await execute('uv', ['run', '--no-project', 'python', traffic, core, root,
    ...pair.map(link => String(link.port))], {timeout: 20000, signal:t.signal});
  t.diagnostic(proof.stdout.trim());
  t.diagnostic('Large relayed transport frames from each peer: ' + pair.map(l => l.stats.relayData).join(', '));
  assert.ok(pair.every(link => link.stats.relayData > 0), 'data must traverse the relay');
});