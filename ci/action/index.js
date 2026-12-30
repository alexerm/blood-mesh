'use strict';

const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const https = require('node:https');
const tls = require('node:tls');
const net = require('node:net');
const crypto = require('node:crypto');
const { spawn, spawnSync } = require('node:child_process');

// Authenticate the exact socket before the HTTP client can write the bearer token.
// A pinned, self-signed leaf replaces CA validation only on this connection.
function pinnedSocket(url, pin) {
  const host = url.hostname.replace(/^\[|\]$/g, '');
  return new Promise((resolve, reject) => {
    const socket = tls.connect({
      host, port: Number(url.port || 443), servername: net.isIP(host) ? undefined : host,
      minVersion: 'TLSv1.3', rejectUnauthorized: false,
    });
    socket.setTimeout(15000, () => socket.destroy(new Error('TLS timeout')));
    socket.once('error', reject);
    socket.once('secureConnect', () => {
      const cert = socket.getPeerX509Certificate();
      const now = Date.now();
      if (!cert || !(Date.parse(cert.validFrom) <= now && now < Date.parse(cert.validTo)) ||
          tls.checkServerIdentity(host, socket.getPeerCertificate()) ||
          !crypto.timingSafeEqual(crypto.createHash('sha256').update(cert.raw).digest(), Buffer.from(pin, 'hex'))) {
        socket.destroy(Object.assign(new Error('Enrollment certificate mismatch'), { code: 'MESH_CERT_MISMATCH' }));
        return;
      }
      resolve(socket);
    });
  });
}

async function request(url, { pin, ...options } = {}) {
  if (pin) {
    const socket = await pinnedSocket(url, pin);
    options.createConnection = () => socket;
  }
  return new Promise((resolve, reject) => {
    const req = https.request(url, { ...options, timeout: 15000 }, res => {
      const parts = [];
      let size = 0;
      res.on('data', chunk => {
        size += chunk.length;
        if (size > 65536) { req.destroy(); return; }
        parts.push(chunk);
      });
      res.on('end', () => res.statusCode >= 200 && res.statusCode < 300
        ? resolve(Buffer.concat(parts)) : reject(Object.assign(new Error('HTTP request failed'), { status: res.statusCode })));
      res.on('error', reject);
    });
    req.on('timeout', () => req.destroy());
    req.on('error', reject);
    req.end();
  });
}

function keygen(mesh, data) {
  const result = spawnSync(mesh, ['keygen', data], { encoding: 'utf8', timeout: 10000 });
  if (result.status !== 0) throw new Error('Key generation failed');
  return result.stdout.trim();
}

function command(program, args, home, budget) {
  if (home) {
    // The probe owns a rootless helper and engine. Bound the whole process group.
    return new Promise((resolve, reject) => {
      const probe = spawn(program, args, { stdio: 'ignore', detached: true,
        env: { ...process.env, MESH_HOME: home } });
      const timer = setTimeout(() => {
        if (probe.pid) {
          try { process.kill(-probe.pid, 'SIGKILL'); }
          catch (error) { if (error.code !== 'ESRCH') reject(error); }
        }
      }, budget);
      probe.once('error', error => { clearTimeout(timer); reject(error); });
      probe.once('exit', code => {
        clearTimeout(timer);
        if (code === 0) resolve();
        else reject(new Error('Probe failed'));
      });
    });
  }
  const result = spawnSync(program, args, { stdio: 'ignore', timeout: 60000 });
  if (result.error || result.status !== 0) throw new Error('Command failed');
}

function start(program, args) {
  const child = spawn(program, args, {
    detached: true, stdio: 'ignore',
    env: { ...process.env, RUNNER_TRACKING_ID: crypto.randomUUID() },
  });
  child.on('error', () => {});
  child.unref();
  return child.pid;
}

function connect(host, port) {
  return new Promise(resolve => {
    const socket = net.createConnection({ host, port });
    socket.setTimeout(1000);
    const finish = ok => { socket.destroy(); resolve(ok); };
    socket.once('connect', () => finish(true));
    socket.once('error', () => finish(false));
    socket.once('timeout', () => finish(false));
  });
}

const defaults = { request, command, keygen, start, connect, now: () => performance.now(), sleep: ms => new Promise(r => setTimeout(r, ms)), platform: os.platform(), procExists: fs.existsSync, readProc: p => fs.readFileSync(p) };
const input = (env, name) => (env[`INPUT_${name.toUpperCase()}`] ?? env[`INPUT_${name.replaceAll('-', '_').toUpperCase()}`] ?? '').trim();

function requestFailure(message, cause) {
  const detail = Number.isInteger(cause?.status) ? 'HTTP ' + cause.status
    : cause instanceof SyntaxError ? 'invalid JSON'
    : cause?.code === 'MESH_CERT_MISMATCH' ? 'check cert-sha256, hostname and certificate expiry'
    : ['ECONNREFUSED', 'ECONNRESET', 'EAI_AGAIN', 'ENOTFOUND', 'ETIMEDOUT', 'DEPTH_ZERO_SELF_SIGNED_CERT', 'UNABLE_TO_VERIFY_LEAF_SIGNATURE'].includes(cause?.code) ? cause.code : 'transport error';
  if (require.main === module) console.error(message + ' (' + detail + ')');
  return new Error(message);
}

async function main(env = process.env, overrides = {}) {
  const io = { ...defaults, ...overrides };
  if (env.GITHUB_STATE) fs.appendFileSync(env.GITHUB_STATE, 'post=true\n');
  if (io.platform !== 'linux') throw new Error('This action requires Linux');
  const broker = new URL(input(env, 'broker-url'));
  if (broker.protocol !== 'https:' || broker.username || broker.password || broker.search || broker.hash || !['', '/'].includes(broker.pathname)) throw new Error('broker-url must be an HTTPS origin');
  const policy = input(env, 'policy');
  const pin = input(env, 'cert-sha256');
  if ((policy && !/^[a-zA-Z0-9][a-zA-Z0-9-]{0,47}$/.test(policy)) ||
      (pin && !/^[a-fA-F0-9]{64}$/.test(pin))) throw new Error('Invalid action inputs');
  const audience = input(env, 'audience');
  const mesh = path.resolve(input(env, 'mesh-path'));
  const server = input(env, 'server');
  const name = input(env, 'device-name');
  const host = input(env, 'target-host');
  const port = Number(input(env, 'target-port'));
  const tun = input(env, 'interface') || 'mesh0';
  const rootless = input(env, 'rootless') === 'true';
  if (!['', 'false', 'true'].includes(input(env, 'rootless')) ||
      (rootless && (!policy || !env.GITHUB_ENV || !/^[a-zA-Z0-9.-]+$/.test(host) ||
        net.isIP(host) || /[\r\n]/.test(server)))) throw new Error('Invalid action inputs');
  const timeout = Number(input(env, 'timeout-seconds') || '30');
  if (!audience || !input(env, 'mesh-path') || !server || !name || !host || !Number.isInteger(port) || port < 1 || port > 65535 || !Number.isInteger(timeout) || timeout < 1 || timeout > 300 || !/^[a-zA-Z0-9_.-]{1,15}$/.test(tun)) throw new Error('Invalid action inputs');
  if (!env.ACTIONS_ID_TOKEN_REQUEST_URL || !env.ACTIONS_ID_TOKEN_REQUEST_TOKEN || !env.GITHUB_STATE || !env.RUNNER_TEMP) throw new Error('GitHub OIDC and runner environment are required');
  if (rootless) io.command(mesh, ['run', '--check-runtime']);
  const oidc = new URL(env.ACTIONS_ID_TOKEN_REQUEST_URL);
  if (oidc.protocol !== 'https:') throw new Error('OIDC URL must use HTTPS');
  oidc.searchParams.set('audience', audience);
  const dir = fs.mkdtempSync(path.join(env.RUNNER_TEMP, 'blood-mesh-'));
  fs.chmodSync(dir, 0o700);
  fs.appendFileSync(env.GITHUB_STATE, `dir=${dir}\n`);
  const ticketPath = path.join(dir, 'ticket');
  const data = path.join(dir, 'device');
  try {
    let response;
    try {
      const body = await io.request(oidc, { headers: {
        Authorization: `Bearer ${env.ACTIONS_ID_TOKEN_REQUEST_TOKEN}`,
        'User-Agent': 'blood-mesh-action', Accept: 'application/json',
      } });
      response = JSON.parse(body.toString('utf8').trim());
    } catch (error) { throw requestFailure('Could not obtain GitHub OIDC token', error); }
    if (typeof response.value !== 'string' || !response.value || /[\r\n]/.test(response.value)) throw new Error('Invalid GitHub OIDC response');
    let ticket;
    const headers = { Authorization: `Bearer ${response.value}` };
    if (policy) headers['X-Mesh-Policy'] = policy;
    if (rootless) {
      const card = io.keygen(mesh, data);
      if (!/^[a-f0-9]{128}$/.test(card)) throw new Error('Invalid device card');
      headers['X-Mesh-Apps'] = card.slice(64);
    }
    try { ticket = await io.request(new URL('/v1/join', broker), { method: 'POST', headers, pin, minVersion: 'TLSv1.3' }); }
    catch (error) { throw requestFailure('Ticket broker request failed', error); }
    if (!ticket.length) throw new Error('Ticket broker returned an empty ticket');
    let bundle;
    if (rootless) {
      bundle = JSON.parse(ticket.toString('utf8'));
      ticket = Buffer.from(bundle.ticket, 'base64');
    }
    if (policy && ticket.length !== 144) throw new Error('Ticket broker returned an invalid ticket');
    if (policy) {
      const secret = crypto.createHash('sha256').update(ticket).digest('hex');
      fs.writeFileSync(path.join(dir, 'release'), JSON.stringify({ origin: broker.origin, policy, pin, secret }), { mode: 0o600, flag: 'wx' });
    }
    fs.writeFileSync(ticketPath, ticket, { mode: 0o600, flag: 'wx' });
    try { io.command(mesh, ['join', data, server, ticketPath, name]); }
    catch { throw new Error('mesh join failed'); }
    fs.unlinkSync(ticketPath);
    if (rootless) {
      for (const [file, value] of [['apps.json', bundle.profile], ['apps.json.sig', bundle.signature]]) {
        if (typeof value !== 'string' || !value) throw new Error('Missing app profile');
        fs.writeFileSync(path.join(data, file), Buffer.from(value, 'base64'), { flag: 'wx', mode: 0o600 });
      }
      fs.writeFileSync(path.join(data, 'endpoint'), server + '\n', { flag: 'wx', mode: 0o600 });
      // The gateway receives the new grant on its next signed snapshot refresh.
      const deadline = io.now() + timeout * 1000;
      for (;;) {
        const remaining = Math.floor(deadline - io.now());
        if (remaining <= 0) throw new Error('Mesh target was not reachable before the timeout');
        try {
          await io.command(mesh, ['explain', 'https://' + host + ':' + port], dir, remaining);
          if (io.now() < deadline) break;
        } catch { /* The gateway may still have the previous snapshot. */ }
        const delay = Math.min(1000, deadline - io.now());
        if (delay > 0) await io.sleep(delay);
      }
      fs.appendFileSync(env.GITHUB_ENV, 'MESH_HOME=' + dir + '\n');
      return;
    }
    // The shell records its PID and then becomes mesh. The post step checks its command line before signalling it.
    const launcher = io.start('sudo', ['-n', '--', 'sh', '-c', 'echo $$ > "$1"; shift; exec "$@"', 'mesh-start', path.join(dir, 'pid'), mesh, 'up', data, server, tun]);
    if (!launcher) throw new Error('Could not start mesh');
    fs.writeFileSync(path.join(dir, 'launcher'), String(launcher), { mode: 0o600 });
    for (let n = 0; n < 100 && !fs.existsSync(path.join(dir, 'pid')); n++) await io.sleep(50);
    if (!fs.existsSync(path.join(dir, 'pid'))) throw new Error('mesh up did not start');
    const deadline = Date.now() + timeout * 1000;
    do {
      let running = false;
      try { io.command(mesh, ['status', data, 'json']); running = true; } catch { /* Still starting. */ }
      if (running && await io.connect(host, port)) return;
      await io.sleep(250);
    } while (Date.now() < deadline);
    throw new Error('Mesh target was not reachable before the timeout');
  } catch (error) {
    try { await cleanup(dir, io); } catch { throw new Error(`${error.message}; cleanup failed`); }
    throw error;
  }
}

async function cleanup(dir, overrides = {}) {
  const io = { ...defaults, ...overrides };
  if (!dir || !fs.existsSync(dir)) return;
  const release = path.join(dir, 'release');
  if (fs.existsSync(release)) {
    try {
      const { origin, policy, pin, secret } = JSON.parse(fs.readFileSync(release, 'utf8'));
      const url = new URL('/v1/leave', origin);
      if (url.protocol !== 'https:' || !/^[a-f0-9]{64}$/.test(secret)) throw new Error();
      await io.request(url, { method: 'POST', pin, minVersion: 'TLSv1.3',
        headers: { Authorization: 'Bearer ' + secret, 'X-Mesh-Policy': policy } });
    } catch {
      console.warn('::warning::Could not confirm ticket release. The ticket expires at its configured deadline.');
    }
  }
  const pidFile = path.join(dir, 'pid');
  const launcherFile = path.join(dir, 'launcher');
  if (!fs.existsSync(pidFile) && fs.existsSync(launcherFile)) {
    const launcher = fs.readFileSync(launcherFile, 'utf8').trim();
    if (!/^[1-9][0-9]*$/.test(launcher)) throw new Error('Invalid launcher process ID');
    const proc = `/proc/${launcher}/cmdline`;
    if (io.procExists(proc)) {
      const args = io.readProc(proc).toString().split('\0');
      if (!args.includes(path.join(dir, 'pid'))) throw new Error('Launcher process identity changed');
      io.command('sudo', ['-n', '--', 'kill', '-TERM', launcher]);
      for (let n = 0; n < 100 && io.procExists(proc); n++) await io.sleep(100);
      if (io.procExists(proc)) throw new Error('Mesh launcher did not stop');
    }
  }
  if (fs.existsSync(pidFile)) {
    const pid = fs.readFileSync(pidFile, 'utf8').trim();
    if (!/^[1-9][0-9]*$/.test(pid)) throw new Error('Invalid mesh process ID');
    const proc = `/proc/${pid}/cmdline`;
    if (io.procExists(proc)) {
      const args = io.readProc(proc).toString().split('\0');
      if (args[1] !== 'up' || args[2] !== path.join(dir, 'device')) throw new Error('Mesh process identity changed');
      io.command('sudo', ['-n', '--', 'kill', '-TERM', pid]);
      for (let n = 0; n < 100 && io.procExists(proc); n++) await io.sleep(100);
      if (io.procExists(proc)) throw new Error('Mesh process did not stop');
    }
  }
  fs.rmSync(dir, { recursive: true, force: true });
}

if (require.main === module) {
  const work = process.env.STATE_post ? cleanup(process.env.STATE_dir) : main();
  const messages = new Set([
    'This action requires Linux', 'broker-url must be an HTTPS origin', 'Invalid action inputs',
    'GitHub OIDC and runner environment are required', 'OIDC URL must use HTTPS',
    'Could not obtain GitHub OIDC token', 'Invalid GitHub OIDC response', 'Ticket broker request failed',
    'Ticket broker returned an empty ticket', 'Ticket broker returned an invalid ticket', 'mesh join failed', 'Could not start mesh',
    'mesh up did not start', 'Mesh target was not reachable before the timeout',
    'Invalid mesh process ID', 'Mesh process identity changed', 'Mesh process did not stop',
    'Invalid launcher process ID', 'Launcher process identity changed', 'Mesh launcher did not stop',
  ]);
  work.catch(error => {
    const message = messages.has(error.message) ? error.message : 'Blood Mesh action failed; check the configuration and runner';
    console.error(`::error::${message}`);
    process.exitCode = 1;
  });
}

module.exports = { main, cleanup, request };
