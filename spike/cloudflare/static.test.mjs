import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { copyFile, mkdtemp, rm } from 'node:fs/promises';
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
const credential = () => randomBytes(32).toString('hex');

test('two permanent devices exchange encrypted frames without a coordinator', {timeout: 40_000}, async t => {
  const root = await mkdtemp(join(tmpdir(), 'mesh-static-'));
  const links = [];
  let relay;
  t.after(async () => {
    try {
      await Promise.all(links.map(link => link.close()));
    } finally {
      try { await relay?.close(); }
      finally { await rm(root, {recursive: true, force: true}); }
    }
  });
  const run = async (...args) => (await execute(core, args, {signal: t.signal, timeout: 5000})).stdout.trim();
  const admin = join(root, 'admin');
  // The signed map format reserves an identity for the coordinator. Keep it offline.
  const placeholder = join(root, 'offline');
  await run('init', admin, 'static', await run('keygen', placeholder));
  const names = ['runner-0', 'runner-1'];
  const cards = await Promise.all(names.map(name => run('keygen', join(root, name))));
  for (const [i, name] of names.entries()) await run('add', admin, name, cards[i], 'main');

  const peers = await Promise.all(names.map(async name => {
    const device = join(root, name);
    await Promise.all(['admin.pub', 'network.map'].map(file => copyFile(join(admin, file), join(device, file))));
    const [ip, approvedName] = (await run('identity', device)).split(' ');
    assert.ok(isIPv4(ip));
    assert.equal(approvedName, name);
    return {ip, token: credential()};
  }));
  assert.notEqual(peers[0].ip, peers[1].ip);
  relay = await startRelay({peers});
  const connect = async token => {
    const link = await bridge({url: relay.url, ca: relay.ca, token});
    links.push(link);
    return link;
  };
  await assert.rejects(connect(credential()), /403/);
  await connect(peers[0].token);
  await assert.rejects(connect(peers[0].token), /409/);
  await connect(peers[1].token);
  assert.notEqual(links[0].port, links[1].port);
  const traffic = fileURLToPath(new URL('./traffic.py', import.meta.url));
  const proof = await execute('uv', ['run', '--no-project', 'python', traffic, core, root,
    ...links.map(link => String(link.port))], {timeout: 20_000, signal: t.signal});
  t.diagnostic(proof.stdout.trim());
  for (const link of links) {
    assert.ok(link.stats.relayData > 0, 'each peer must send relayed payloads');
    assert.ok(link.stats.received > 0, 'each peer must receive relayed frames');
  }
});