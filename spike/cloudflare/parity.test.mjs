import test from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

test('native and Wasm relay decisions and header bytes match', t => {
  const wasm = new WebAssembly.Module(readFileSync(new URL('./frame.wasm', import.meta.url)));
  assert.deepEqual(WebAssembly.Module.imports(wasm), []);
  const api = new WebAssembly.Instance(wasm).exports;
  api.__wasm_call_ctors?.();
  const ptr = api.blood_alloc(2048, 16) >>> 0;
  assert.ok(ptr);
  const vectors = [];
  for (const kind of [1,2,3,4,16,17,99]) {
    for (const size of [0,4,8,11,12,39,40,41,71,72,73,99,100,101,155,156,157,2048]) {
      vectors.push([0xf1020304, 16, 0x81020304, kind, size]);
    }
  }
  vectors.push([0,16,7,4,40], [3,16,0,4,40], [3,4,7,4,40]);
  const native = JSON.parse(execFileSync('uv', ['run', '--no-project', 'python', '-c', `
import ctypes as c, json, struct, sys
route = c.CDLL(sys.argv[1]).route_frame
route.argtypes = [c.c_uint32, c.c_void_p, c.c_size_t]
route.restype = c.c_uint32
results = []
for src, outer, dest, kind, size in json.load(sys.stdin):
    packet = c.create_string_buffer(2048)
    struct.pack_into("<III", packet, 0, outer, dest, kind)
    results.append([route(src, packet, size), packet.raw[:12].hex()])
print(json.dumps(results))
`, fileURLToPath(new URL('./frame.native', import.meta.url))], {input: JSON.stringify(vectors)}));
  for (const [index, [src, outer, dest, kind, size]] of vectors.entries()) {
    const packet = Buffer.from(api.memory.buffer, ptr, 2048);
    packet.fill(0);
    packet.writeUInt32LE(outer);
    packet.writeUInt32LE(dest,4);
    packet.writeUInt32LE(kind,8);
    const decision = api.route_frame(src, ptr, size) >>> 0;
    assert.deepEqual([decision, packet.toString('hex', 0, 12)], native[index]);
    const valid = src && dest && outer === 16 &&
      (kind === 4 ? size >= 40 : size === ({1:156,2:100,3:72,17:12})[kind]);
    assert.equal(decision, valid ? dest : 0);
    assert.equal(packet.readUInt32LE(4), valid ? src : dest);
  }
  t.diagnostic(vectors.length + ' matching decisions');
});