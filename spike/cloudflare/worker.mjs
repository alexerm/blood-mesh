// One experimental mesh per deployment. Routing IDs are assigned by the object.
import validator from './frame.wasm';
const frame = new WebAssembly.Instance(validator).exports;
frame.__wasm_call_ctors?.();
const encoder = new TextEncoder();
const decoder = new TextDecoder();
const MAX = 2048;
const ID = 36;
// One fixed scratch area per isolate. Copy the result before yielding control.
const scratch = frame.blood_alloc(MAX, 16) >>> 0;
if (!scratch) throw new Error('Wasm allocation failed');

function roster(config) {
  const peers = JSON.parse(config);
  if (!Array.isArray(peers) || !peers.length || peers.length > 128)
    throw new Error('Invalid peer count');
  const ips = new Set();
  const tokens = new Set();
  return peers.map(({ip, token}) => {
    const parts = ip.split('.').map(Number);
    const address = parts.reduce((v, n) => v * 256 + n, 0);
    if (parts.length !== 4 || parts.join('.') !== ip || !address ||
        !parts.every(n => Number.isInteger(n) && n >= 0 && n <= 255) ||
        !/^[0-9a-f]{64}$/.test(token) || ips.has(address) || tokens.has(token))
      throw new Error('Invalid static peer');
    ips.add(address);
    tokens.add(token);
    return {address, token};
  });
}

function authorized(request, token) {
  const header = request.headers.get('Authorization') || '';
  if (!/^[a-f0-9]{64}$/.test(token) || !/^Bearer [a-f0-9]{64}$/.test(header)) return false;
  return crypto.subtle.timingSafeEqual(encoder.encode(header.slice(7)), encoder.encode(token));
}

export default {
  fetch(request, env) {
    const role = new URL(request.url).pathname;
    if (request.method !== 'GET' || request.headers.get('Upgrade')?.toLowerCase() !== 'websocket')
      return new Response(null, {status: 426});
    if (env.PEERS !== undefined) {
      if (role !== '/client') return new Response(null, {status: 403});
      return env.RELAY.get(env.RELAY.idFromName('static')).fetch(request);
    }
    const secret = role === '/owner' ? env.OWNER : role === '/client' ? env.CLIENT : null;
    if (!authorized(request, secret) || env.OWNER === env.CLIENT)
      return new Response(null, {status: 403});
    const room = env.RELAY.get(env.RELAY.idFromName('spike'));
    return room.fetch(request);
  }
};

export class Relay {
  constructor(ctx, env) {
    this.ctx = ctx;
    this.peers = env.PEERS === undefined ? null : roster(env.PEERS);
  }

  live(tag) {
    return this.ctx.getWebSockets(tag).find(s => s.readyState === WebSocket.OPEN);
  }

  fetch(request) {
    if (this.peers) {
      const peer = this.peers.find(p => authorized(request, p.token));
      if (!peer) return new Response(null, {status: 403});
      const tag = 'peer:' + peer.address;
      if (this.live(tag)) return new Response(null, {status: 409});
      const [external, internal] = Object.values(new WebSocketPair());
      this.ctx.acceptWebSocket(internal, [tag]);
      internal.serializeAttachment(peer.address);
      return new Response(null, {status: 101, webSocket: external});
    }
    const owner = new URL(request.url).pathname === '/owner';
    const connected = this.live('owner');
    if (owner && connected) return new Response(null, {status: 409});
    if (!owner && !connected) return new Response(null, {status: 503});
    if (this.ctx.getWebSockets().length >= 129) return new Response(null, {status: 429});
    const [external, internal] = Object.values(new WebSocketPair());
    const id = owner ? 'owner' : crypto.randomUUID();
    this.ctx.acceptWebSocket(internal, [id]);
    internal.serializeAttachment(id);
    return new Response(null, {status: 101, webSocket: external});
  }

  webSocketMessage(socket, data) {
    const sender = socket.deserializeAttachment();
    if (this.peers) {
      if (!(data instanceof ArrayBuffer) || data.byteLength > MAX)
        return socket.close(1008, 'invalid datagram');
      const bytes = new Uint8Array(frame.memory.buffer, scratch, data.byteLength);
      bytes.set(new Uint8Array(data));
      const dest = frame.route_frame(sender, scratch, bytes.byteLength) >>> 0;
      if (!dest) return socket.close(1008, 'invalid relay frame');
      if (dest !== sender) this.live('peer:' + dest)?.send(bytes.slice());
      return;
    }
    const prefix = sender === 'owner' ? ID : 0;
    if (!(data instanceof ArrayBuffer) || data.byteLength <= prefix || data.byteLength > prefix + MAX)
      return socket.close(1008, 'invalid datagram');
    const view = new DataView(data, prefix);
    if (view.byteLength < 4 || !frame.valid_frame(view.getUint32(0, true), view.byteLength,
        view.byteLength >= 12 ? view.getUint32(8, true) : 0))
      return socket.close(1008, 'unexpected mesh frame');
    if (prefix) {
      const id = decoder.decode(data.slice(0, ID));
      if (/^[0-9a-f-]{36}$/.test(id)) this.live(id)?.send(data.slice(ID));
    } else {
      const owner = this.live('owner');
      if (!owner) return socket.close(1013, 'coordinator unavailable');
      const frame = new Uint8Array(ID + data.byteLength);
      frame.set(encoder.encode(sender));
      frame.set(new Uint8Array(data), ID);
      owner.send(frame);
    }
  }

  webSocketClose(socket, code) {
    if (code && code !== 1006 && socket.readyState !== WebSocket.CLOSED) socket.close();
    if (this.peers) return;
    const id = socket.deserializeAttachment();
    if (id === 'owner') {
      for (const peer of this.ctx.getWebSockets()) {
        if (peer.readyState === WebSocket.OPEN && peer.deserializeAttachment() !== 'owner')
          peer.close(1012, 'reconnect');
      }
    } else {
      // A header without a payload releases this client's local UDP socket.
      this.live('owner')?.send(encoder.encode(id));
    }
  }

  webSocketError(socket) { this.webSocketClose(socket); }
}
