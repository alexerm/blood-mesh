'use strict';

const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const https = require('node:https');
const net = require('node:net');
const crypto = require('node:crypto');
const { spawn, spawnSync } = require('node:child_process');

function request(url, options = {}) {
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

function command(program, args) {
  const result = spawnSync(program, args, { stdio: 'ignore', timeout: 40000 });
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

const defaults = { request, command, start, connect, sleep: ms => new Promise(r => setTimeout(r, ms)), platform: os.platform(), procExists: fs.existsSync, readProc: p => fs.readFileSync(p) };
const input = (env, name) => (env[`INPUT_${name.toUpperCase()}`] ?? env[`INPUT_${name.replaceAll('-', '_').toUpperCase()}`] ?? '').trim();

function requestFailure(message, cause) {
  const detail = Number.isInteger(cause?.status) ? 'HTTP ' + cause.status
    : cause instanceof SyntaxError ? 'invalid JSON'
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
  const audience = input(env, 'audience');
  const mesh = path.resolve(input(env, 'mesh-path'));
  const server = input(env, 'server');
  const name = input(env, 'device-name');
  const host = input(env, 'target-host');
  const port = Number(input(env, 'target-port'));
  const tun = input(env, 'interface') || 'mesh0';
  const timeout = Number(input(env, 'timeout-seconds') || '30');
  if (!audience || !input(env, 'mesh-path') || !server || !name || !host || !Number.isInteger(port) || port < 1 || port > 65535 || !Number.isInteger(timeout) || timeout < 1 || timeout > 300 || !/^[a-zA-Z0-9_.-]{1,15}$/.test(tun)) throw new Error('Invalid action inputs');
  if (!env.ACTIONS_ID_TOKEN_REQUEST_URL || !env.ACTIONS_ID_TOKEN_REQUEST_TOKEN || !env.GITHUB_STATE || !env.RUNNER_TEMP) throw new Error('GitHub OIDC and runner environment are required');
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
    try { ticket = await io.request(new URL('/v1/join', broker), { method: 'POST', headers: { Authorization: `Bearer ${response.value}` } }); }
    catch (error) { throw requestFailure('Ticket broker request failed', error); }
    if (!ticket.length) throw new Error('Ticket broker returned an empty ticket');
    fs.writeFileSync(ticketPath, ticket, { mode: 0o600, flag: 'wx' });
    try { io.command(mesh, ['join', data, server, ticketPath, name]); }
    catch { throw new Error('mesh join failed'); }
    fs.unlinkSync(ticketPath);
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
    'Ticket broker returned an empty ticket', 'mesh join failed', 'Could not start mesh',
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

module.exports = { main, cleanup };
