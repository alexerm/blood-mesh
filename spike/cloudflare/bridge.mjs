import WebSocket from 'ws';
import { createSocket } from 'node:dgram';
import { once } from 'node:events';

const local = '127.0.0.1';
const ID = 36;
const MAX = 2048;

// One loopback UDP endpoint per Mesh process. The two sides only dial out.
export async function bridge({url, token, serverPort, ca}) {
  const owner = serverPort !== undefined;
  if (new URL(url).protocol !== 'wss:' || (owner &&
      (!Number.isInteger(serverPort) || serverPort < 1 || serverPort > 65535)))
    throw new Error('Expected WSS and a valid coordinator port');
  const ws = new WebSocket(new URL(owner ? '/owner' : '/client', url), {
    headers: { Authorization: 'Bearer ' + token }, ca, minVersion: 'TLSv1.3',
    perMessageDeflate: false, maxPayload: MAX + ID, handshakeTimeout: 5000
  });
  const routes = new Map();
  const stats = {sent: 0, received: 0, dropped: 0, relayData: 0};
  const closed = new Promise(resolve => ws.once('close', () => {
    for (const socket of routes.values()) socket.close();
    routes.clear();
    resolve();
  }));
  function send(packet) {
    if (ws.readyState !== WebSocket.OPEN || ws.bufferedAmount > 262144) {
      stats.dropped++;
      return;
    }
    ws.send(packet);
    stats.sent++;
  }
  function socket(id) {
    const udp = createSocket('udp4');
    routes.set(id, udp);
    udp.on('error', () => ws.terminate());
    return udp;
  }

  let source;
  const client = owner ? null : socket('client');
  if (client) {
    client.on('message', (data, from) => {
      if (!data.length || data.length > MAX) return;
      if (data.length >= 1228 && data.readUInt32LE(0) === 16 && data.readUInt32LE(8) === 4)
        stats.relayData++;
      source = from.port;
      send(data);
    });
    client.bind(0, local);
  }
  ws.on('message', (data, binary) => {
    if (!binary) return ws.close(1008);
    stats.received++;
    if (client) {
      if (source && data.length <= MAX) client.send(data, source, local);
      return;
    }
    const header = data.subarray(0, ID);
    const id = header.toString();
    if (!/^[0-9a-f-]{36}$/.test(id)) return;
    let udp = routes.get(id);
    if (data.length === ID) {
      routes.delete(id);
      udp?.close();
      return;
    }
    if (!udp) {
      if (routes.size >= 128) return;
      udp = socket(id);
      udp.on('message', (payload, from) => {
        if (from.port === serverPort && payload.length && payload.length <= MAX)
          send(Buffer.concat([header, payload]));
      });
      udp.bind(0, local);
    }
    udp.send(data.subarray(ID), serverPort, local);
  });
  try {
    await Promise.all([once(ws, 'open'), ...(client ? [once(client, 'listening')] : [])]);
  } catch (e) {
    ws.terminate();
    throw e;
  }
  ws.on('error', () => ws.terminate());
  return {
    port: client?.address().port, stats, closed,
    async close() {
      ws.close();
      const timer = setTimeout(() => ws.terminate(), 1500);
      try { await closed; } finally { clearTimeout(timer); }
    }
  };
}
