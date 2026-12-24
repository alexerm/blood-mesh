import assert from 'node:assert/strict';
import { createSocket } from 'node:dgram';
import { once } from 'node:events';
import { randomBytes } from 'node:crypto';
import { startRelay } from './local.mjs';
import { bridge } from './bridge.mjs';

const cleanup = [];
const local = '127.0.0.1';
async function socket() {
  const udp = createSocket('udp4');
  udp.bind(0, local);
  await once(udp, 'listening');
  cleanup.push(() => udp.close());
  return udp;
}
async function connect(options) {
  const link = await bridge(options);
  cleanup.push(() => link.close());
  return link;
}

async function roundtrip(udp, port, size) {
  const data = randomBytes(size);
  data.writeUInt32LE(4, 0); // Transport-shaped synthetic echo payload.
  const response = once(udp, 'message', { signal: AbortSignal.timeout(3000) });
  const start = performance.now();
  udp.send(data, port, local);
  const [reply, from] = await response;
  const elapsed = performance.now() - start;
  assert.equal(from.port, port);
  assert.deepEqual(reply, data);
  return elapsed;
}

async function measure(label, clients, rounds) {
  const samples = [];
  const start = performance.now();
  for (let i=0; i<rounds; i++) {
    samples.push(...await Promise.all(clients.map(({udp,port}) => roundtrip(udp,port,1200))));
  }
  const elapsed = performance.now() - start;
  samples.sort((a,b) => a-b);
  const percentile = n => +samples[Math.ceil(samples.length*n/100)-1].toFixed(2);
  console.log(JSON.stringify({ label, clients: clients.length, replies: samples.length,
    p50_ms: percentile(50), p95_ms: percentile(95), elapsed_ms: Math.round(elapsed),
    roundtrips_per_second: Math.round(1000*samples.length/elapsed) }));
}

let relay;
try {
  const echo = await socket();
  const serverPort = echo.address().port;
  const seen = new Set();
  echo.on('message', (packet, from) => {
    seen.add(from.port);
    echo.send(packet, from.port, local);
  });
  const direct = await socket();
  await measure('direct UDP', [{udp:direct, port:serverPort}], 100);
  seen.clear();
  relay = await startRelay();
  const {url,ca,client,owner} = relay;
  const server = await connect({url,ca,token:owner,serverPort});
  const clients = [];
  async function add() {
    const link = await connect({url,ca,token:client});
    clients.push({udp:await socket(), port:link.port, link});
  }
  await add();
  await roundtrip(clients[0].udp, clients[0].port, 2048);
  await measure('WSS',clients,100);
  for (const n of [4, 15, 20, 20, 20, 20]) {
    const results = await Promise.allSettled(Array.from({length:n}, add));
    for (const result of results) if (result.status === 'rejected') throw result.reason;
    console.log('Connected', clients.length, '/ 100');
  }
  await measure('WSS', clients, 10);
  assert.equal(seen.size, 100);
  assert.equal(server.stats.dropped, 0);
  assert.ok(clients.every(c => c.link.stats.dropped === 0));
  console.log('Verified 100 distinct source ports and every reply payload.');
} finally {
  await Promise.allSettled(cleanup.reverse().map(close => close()));
  await relay?.close();
}
