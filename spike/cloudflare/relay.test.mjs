import assert from 'node:assert/strict';
import test from 'node:test';
import { once } from 'node:events';
import WebSocket from 'ws';
import { startRelay } from './local.mjs';
import { bridge } from './bridge.mjs';

test('role separation, single coordinator and disconnect propagation', {timeout: 40000}, async t => {
  const relay = await startRelay();
  const {url, ca, owner, client} = relay;
  const endpoint = {url, ca, serverPort: 51820};
  const sockets = [];
  t.after(async () => {
    await Promise.all(sockets.map(s => s.close()));
    await relay.close();
  });
  await assert.rejects(bridge({url,ca,token:client}), /503/);
  await assert.rejects(bridge({...endpoint, token:client}), /403/);
  const server = await bridge({...endpoint, token:owner});
  sockets.push(server);
  await assert.rejects(bridge({...endpoint, token:owner}), /409/);
  await assert.rejects(bridge({url,ca,token:owner}), /403/);
  const malformed = new WebSocket(url + '/client', {ca, headers:{Authorization:'Bearer ' + client}});
  await once(malformed, 'open');
  const rejection = once(malformed, 'close');
  malformed.send(Buffer.alloc(100));
  const [code, reason] = await rejection;
  assert.equal(code, 1008);
  assert.equal(reason.toString(), 'unexpected mesh frame');
  const device = await bridge({url,ca,token:client});
  sockets.push(device);
  const start = performance.now();
  await server.close();
  await device.closed;
  t.diagnostic('Coordinator close to client disconnect: ' + Math.round(performance.now()-start) + ' ms');
  const replacement = await bridge({...endpoint, token:owner});
  sockets.push(replacement);
});
