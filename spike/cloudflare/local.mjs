import { Miniflare, convertV4MiniflareOptions } from 'miniflare';
import { randomBytes } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

export async function startRelay({peers} = {}) {
  const dir = mkdtempSync(join(tmpdir(), 'relay-tls-'));
  const owner = randomBytes(32).toString('hex');
  const client = randomBytes(32).toString('hex');
  let mf;
  try {
    execFileSync('openssl', ['req','-x509','-newkey','ec','-pkeyopt','ec_paramgen_curve:secp384r1',
      '-sha384','-nodes','-days','1','-subj','/CN=localhost','-addext','subjectAltName=IP:127.0.0.1',
      '-out','cert.pem','-keyout','key.pem'], {cwd: dir, stdio: 'pipe'});
    const ca = readFileSync(join(dir,'cert.pem'), 'utf8');
    mf = new Miniflare(convertV4MiniflareOptions({
      host: '127.0.0.1', port: 0, https: true, httpsCert: ca,
      httpsKey: readFileSync(join(dir,'key.pem'), 'utf8'),
      name:'mesh-relay', compatibilityDate: '2026-05-01',
      modulesRoot: fileURLToPath(new URL('.', import.meta.url)),
      modules: [
        {type:'ESModule', path:fileURLToPath(new URL('./worker.mjs', import.meta.url))},
        {type:'CompiledWasm', path:fileURLToPath(new URL('./frame.wasm', import.meta.url))}
      ],
      durableObjects: { RELAY: {className: 'Relay', useSQLite: true} },
      bindings: peers ? { PEERS: JSON.stringify(peers) } : { OWNER: owner, CLIENT: client }
    }));
    const address = await mf.ready;
    return {url: 'wss://' + address.host, owner, client, ca, close: () => mf.dispose()};
  } catch (e) {
    await mf?.dispose();
    throw e;
  } finally { rmSync(dir, {recursive:true, force:true}); }
}
