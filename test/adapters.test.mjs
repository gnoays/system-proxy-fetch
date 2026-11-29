import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { once } from 'node:events';
import http from 'node:http';
import http2 from 'node:http2';
import https from 'node:https';
import net from 'node:net';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import tls from 'node:tls';
import { pathToFileURL } from 'node:url';
import util from 'node:util';
import zlib from 'node:zlib';
import { Agent, getGlobalDispatcher, request, setGlobalDispatcher, upgrade as undiciUpgrade } from 'undici';
import native from 'proxy-watch';
import { RouteError, Routes, passwordStates, usableSteps, variableRejection } from '../dist/core.mjs';
import { SystemProxyDispatcher, negotiateAuth } from '../dist/undici.mjs';
import { systemProxyAgent } from '../dist/agent.mjs';
import { decodeUserinfo, parseChallenge, withValidEscapes } from '../dist/auth.mjs';
import { selfSigned } from './certs.mjs';

const listen = (server) =>
  new Promise((resolve) => server.listen(0, '127.0.0.1', () => resolve(server)));

const originSeen = [];
const proxySeen = [];
const proxyConnectionHeaders = [];
const connectSeen = [];
let origin;
let proxy;
let tlsOrigin;
let connectProxy;
let tlsConnectProxy;
let resetProxy;
const slowSockets = new Map();
let proxyConnections = 0;
let originConnections = 0;
let port;
let tlsPort;
let proxyUrl;
let connectProxyUrl;
let tlsConnectProxyUrl;
let resetProxyUrl;
let env;

before(async () => {
  origin = await listen(
    http.createServer((req, res) => {
      let body = '';
      req.on('data', (chunk) => (body += chunk));
      req.on('end', () => {
        originSeen.push([req.url, req.headers['proxy-authorization'], body]);
        if (!req.url.endsWith('/slow')) return res.end(`origin saw ${req.url}`);
        slowSockets.set(req.url, req.socket);
        res.write('origin saw ');
        setTimeout(() => res.end(req.url), 300);
      });
    }),
  );
  origin.on('upgrade', (req, socket) => {
    originSeen.push([req.url, req.headers['proxy-authorization']]);
    socket.end('HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n');
  });
  origin.on('connect', (req, socket) => socket.end(`HTTP/1.1 200 OK\r\nX-Target: ${req.url}\r\n\r\n`));
  proxy = await listen(
    http.createServer((req, res) => {
      proxySeen.push([req.url, req.headers['proxy-authorization']]);
      proxyConnectionHeaders.push(req.headers['proxy-connection']);
      const upstream = http.request(
        req.url.replace('origin.test', '127.0.0.1'),
        { method: req.method },
        (response) => response.pipe(res),
      );
      req.pipe(upstream);
    }),
  );
  const { key, cert } = selfSigned('origin.test');
  tlsOrigin = await listen(
    https.createServer({ key, cert }, (req, res) => {
      originSeen.push([req.url, req.headers['proxy-authorization']]);
      req.resume();
      req.on('end', () => res.end(`origin saw ${req.url}`));
    }),
  );
  connectProxy = await listen(tunnelling(http.createServer()));
  tlsConnectProxy = await listen(tunnelling(https.createServer({ key, cert })));
  proxy.on('connection', () => (proxyConnections += 1));
  origin.on('connection', () => (originConnections += 1));
  resetProxy = await listen(net.createServer((socket) => socket.once('data', () => socket.destroy())));
  port = origin.address().port;
  tlsPort = tlsOrigin.address().port;
  proxyUrl = `http://user:pass@127.0.0.1:${proxy.address().port}`;
  connectProxyUrl = `http://user:pass@127.0.0.1:${connectProxy.address().port}`;
  tlsConnectProxyUrl = `https://user:pass@127.0.0.1:${tlsConnectProxy.address().port}`;
  resetProxyUrl = `http://127.0.0.1:${resetProxy.address().port}`;
  env = { http_proxy: proxyUrl, no_proxy: 'localhost' };
});

after(() => {
  origin.close();
  proxy.close();
  tlsOrigin.close();
  connectProxy.close();
  tlsConnectProxy.close();
  resetProxy.close();
});

function tunnelling(server) {
  server.on('connect', (req, client, head) => {
    connectSeen.push([req.url, req.headers['proxy-authorization']]);
    const port = Number(String(req.url).split(':').pop());
    const upstream = net.connect(port, '127.0.0.1', () => {
      client.write('HTTP/1.1 200 Connection Established\r\n\r\n');
      if (head.length) upstream.write(head);
      client.pipe(upstream);
      upstream.pipe(client);
    });
    upstream.on('error', () => client.destroy());
    client.on('error', () => upstream.destroy());
  });
  return server;
}

const url = (path, host = 'origin.test') => `http://${host}:${port}${path}`;
const tlsUrl = (path) => `https://origin.test:${tlsPort}${path}`;

class FixedRoutes extends Routes {
  constructor(route) {
    super({ env: {}, precedence: 'ignore', watch: false });
    this.fixed = route;
  }
  async route() {
    return this.fixed;
  }
}

class GatedRoutes extends FixedRoutes {
  constructor(route, hold) {
    super(route);
    this.hold = hold;
    this.reads = 0;
    this.gate = new Promise((resolve) => (this.release = resolve));
  }
  async route(snapshot, target) {
    this.reads += 1;
    if (target.endsWith(this.hold)) await this.gate;
    return this.fixed;
  }
}

const tick = () => new Promise((resolve) => setImmediate(resolve));

async function answering(path) {
  while (!slowSockets.has(path)) await new Promise((resolve) => setTimeout(resolve, 5));
}

const closesWithin = (socket, ms) =>
  socket.destroyed
    ? Promise.resolve(true)
    : Promise.race([
        new Promise((resolve) => socket.once('close', () => resolve(true))),
        new Promise((resolve) => setTimeout(() => resolve(false), ms).unref()),
      ]);

test('a PAC route no engine ran, and steps the client cannot speak, are errors', () => {
  assert.throws(() => usableSteps({ kind: 'pac' }, () => true), RouteError);
  assert.throws(() => usableSteps({ kind: 'steps', steps: ['socks4://p:1', 'direct'] }, () => false), /socks4/);
  assert.deepEqual(usableSteps({ kind: 'steps', steps: ['socks4://p:1', 'http://p:2', 'direct'] }, (s) => s === 'http'), [
    'http://p:2',
    'direct',
  ]);
  assert.deepEqual(usableSteps({ kind: 'steps', steps: ['direct'] }, () => false), ['direct']);
  assert.throws(() => usableSteps({ kind: 'steps', steps: ['socks4://p:1'] }, () => false), /socks4/);
});

test('fetch: a proxied request carries the credentials to the proxy', async () => {
  const dispatcher = new SystemProxyDispatcher({ env, precedence: 'before-system' });
  const response = await fetch(url('/a'), { dispatcher });
  assert.equal(await response.text(), 'origin saw /a');
  assert.deepEqual(proxySeen.at(-1), [url('/a'), 'Basic dXNlcjpwYXNz']);
  await dispatcher.close();
});

test('fetch: the dispatcher set as the global one routes a fetch that names none', async () => {
  const dispatcher = new SystemProxyDispatcher({ env, precedence: 'before-system' });
  const previous = getGlobalDispatcher();
  setGlobalDispatcher(dispatcher);
  try {
    const response = await fetch(url('/global'));
    assert.equal(await response.text(), 'origin saw /global');
    assert.deepEqual(proxySeen.at(-1), [url('/global'), 'Basic dXNlcjpwYXNz']);
  } finally {
    setGlobalDispatcher(previous);
    await dispatcher.close();
  }
});

test('fetch: a bypassed destination goes direct', async () => {
  const dispatcher = new SystemProxyDispatcher({ env, precedence: 'before-system' });
  const before = proxySeen.length;
  const response = await fetch(url('/b', 'localhost'), { dispatcher });
  assert.equal(await response.text(), 'origin saw /b');
  assert.equal(proxySeen.length, before);
  await dispatcher.close();
});

const fallbackSteps = () => ['http://127.0.0.1:1', 'socks4://127.0.0.1:1', proxyUrl];

test('fetch: a step that cannot connect hands the request to the next', async () => {
  const dispatcher = new SystemProxyDispatcher({
    routes: new FixedRoutes({ kind: 'steps', steps: fallbackSteps() }),
  });
  const response = await fetch(url('/f'), { dispatcher });
  assert.equal(await response.text(), 'origin saw /f');
  await dispatcher.close();
});

test('fetch: a request with a stream body is handed to the next step', async () => {
  const dispatcher = new SystemProxyDispatcher({
    routes: new FixedRoutes({ kind: 'steps', steps: fallbackSteps() }),
  });
  let pulls = 0;
  const body = new ReadableStream({
    pull(controller) {
      pulls += 1;
      controller.enqueue(new TextEncoder().encode('streamed'));
      controller.close();
    },
  });
  const response = await fetch(url('/body'), { dispatcher, method: 'POST', body, duplex: 'half' });
  assert.equal(await response.text(), 'origin saw /body');
  assert.equal(originSeen.at(-1)[2], 'streamed');
  assert.equal(pulls, 1);
  await dispatcher.close();
});

test('fetch: a PAC route no engine ran fails rather than going direct', async () => {
  const before = originSeen.length;
  const dispatcher = new SystemProxyDispatcher({ routes: new FixedRoutes({ kind: 'pac' }) });
  await assert.rejects(fetch(url('/pac', 'localhost'), { dispatcher }), (error) => {
    assert.equal(error.cause?.code, 'ERR_PROXY_ROUTE');
    return true;
  });
  assert.equal(originSeen.length, before);
  await dispatcher.close();
});

test('http.Agent: a proxied request carries the credentials to the proxy', async () => {
  const agent = systemProxyAgent({ env, precedence: 'before-system' });
  const body = await new Promise((resolve, reject) =>
    http
      .get(url('/agent'), { agent }, (res) => {
        let text = '';
        res.on('data', (chunk) => (text += chunk));
        res.on('end', () => resolve(text));
      })
      .on('error', reject),
  );
  assert.equal(body, 'origin saw /agent');
  assert.deepEqual(proxySeen.at(-1), [url('/agent'), 'Basic dXNlcjpwYXNz']);
  agent.destroy();
});

test('fetch: an https request goes through CONNECT and carries credentials to the proxy', async () => {
  const dispatcher = new SystemProxyDispatcher({
    routes: new FixedRoutes({ kind: 'steps', steps: [connectProxyUrl] }),
    requestTls: { rejectUnauthorized: false },
  });
  const tunnels = connectSeen.length;
  const response = await fetch(tlsUrl('/https'), { dispatcher });
  assert.equal(await response.text(), 'origin saw /https');
  assert.deepEqual(connectSeen.slice(tunnels), [[`origin.test:${tlsPort}`, 'Basic dXNlcjpwYXNz']]);
  await dispatcher.close();
});

test('http.Agent: an https request goes through CONNECT and carries credentials to the proxy', async () => {
  const agent = systemProxyAgent({
    routes: new FixedRoutes({ kind: 'steps', steps: [connectProxyUrl] }),
  });
  const tunnels = connectSeen.length;
  const body = await new Promise((resolve, reject) =>
    https
      .get(tlsUrl('/agent-https'), { agent, rejectUnauthorized: false }, (res) => {
        let text = '';
        res.on('data', (chunk) => (text += chunk));
        res.on('end', () => resolve(text));
      })
      .on('error', reject),
  );
  assert.equal(body, 'origin saw /agent-https');
  assert.deepEqual(connectSeen.slice(tunnels), [[`origin.test:${tlsPort}`, 'Basic dXNlcjpwYXNz']]);
  agent.destroy();
});

test('http.Agent: one agent takes http and https requests whatever the application sets on Error', async (t) => {
  const { prepareStackTrace, stackTraceLimit } = Error;
  t.after(() => Object.assign(Error, { prepareStackTrace, stackTraceLimit }));
  const formatter = () => 'formatted by the application';
  Object.assign(Error, { prepareStackTrace: formatter, stackTraceLimit: 0 });
  const agent = systemProxyAgent({ routes: new FixedRoutes({ kind: 'steps', steps: ['direct'] }) });
  assert.equal(await httpText(`https://127.0.0.1:${tlsPort}/both`, agent, true), 'origin saw /both');
  assert.equal(await httpText(url('/both', '127.0.0.1'), agent), 'origin saw /both');
  assert.equal(Error.prepareStackTrace, formatter);
  assert.equal(Error.stackTraceLimit, 0);
  agent.destroy();
});

test('http.Agent: an https URL with no port goes to 443, and a protocol set on the agent stays', async (t) => {
  const { prepareStackTrace, stackTraceLimit } = Error;
  t.after(() => Object.assign(Error, { prepareStackTrace, stackTraceLimit }));
  Object.assign(Error, { prepareStackTrace: () => 'formatted by the application', stackTraceLimit: 0 });
  const agent = systemProxyAgent({ routes: new FixedRoutes({ kind: 'steps', steps: [connectProxyUrl] }) });
  const tunnels = connectSeen.length;
  await assert.rejects(httpText('https://origin.test/', agent, true));
  assert.deepEqual(connectSeen.slice(tunnels).map(([target]) => target), ['origin.test:443']);
  assert.equal(agent.protocol, undefined);
  agent.protocol = 'https:';
  agent.defaultPort = 8443;
  assert.equal(agent.protocol, 'https:');
  assert.equal(agent.defaultPort, 8443);
  agent.destroy();
});

test('http.Agent: a port Node refuses fails the request on every kind of step', async () => {
  for (const [steps, module] of [
    [['direct'], http],
    [[proxyUrl], http],
    [[connectProxyUrl], https],
  ]) {
    const agent = systemProxyAgent({ routes: new FixedRoutes({ kind: 'steps', steps }) });
    const forwarded = proxySeen.length;
    const tunnels = connectSeen.length;
    for (const bad of ['not-a-port', '70000', '8.5']) {
      await assert.rejects(
        new Promise((resolve, reject) =>
          module.get({ host: 'origin.test', port: bad, path: '/bad-port', agent }, resolve).on('error', reject),
        ),
        { code: 'ERR_SOCKET_BAD_PORT' },
        `${steps[0]}, ${bad}`,
      );
    }
    assert.equal(proxySeen.length, forwarded, steps[0]);
    assert.equal(connectSeen.length, tunnels, steps[0]);
    agent.destroy();
  }
});

test('http.Agent: an https URL with no port goes to 443 under frozen intrinsics', () => {
  const script = `
    import https from 'node:https';
    import { systemProxyAgent } from ${JSON.stringify(new URL('../dist/agent.mjs', import.meta.url).href)};
    // Direct whatever the OS is set to: the variables come first and bypass the destination.
    const agent = systemProxyAgent({
      env: { all_proxy: 'http://127.0.0.1:1', no_proxy: '127.0.0.1' },
      precedence: 'before-system',
      watch: false,
    });
    https.get('https://127.0.0.1/', { agent }).on('error', (error) => {
      console.log(JSON.stringify({ code: error.code, port: error.port }));
      agent.destroy();
    });`;
  const out = execFileSync(process.execPath, ['--frozen-intrinsics', '--no-warnings', '--input-type=module', '-e', script], {
    encoding: 'utf8',
    timeout: 30_000,
  });
  assert.deepEqual(JSON.parse(out), { code: 'ECONNREFUSED', port: 443 });
});

test('a *_proxy value that does not parse is warned of once, credentials masked', () => {
  const script = `
    import { Routes } from ${JSON.stringify(new URL('../dist/core.mjs', import.meta.url).href)};
    const warnings = [];
    process.on('warning', (warning) => warnings.push([warning.code, warning.message]));
    const env = { https_proxy: 'ftp://user:secret@127.0.0.1:21' };
    new Routes({ env, watch: false });
    new Routes({ env, watch: false });
    new Routes({ env: {}, precedence: 'ignore', watch: false });
    setImmediate(() => console.log(JSON.stringify(warnings)));`;
  const out = execFileSync(process.execPath, ['--input-type=module', '-e', script], { encoding: 'utf8', timeout: 30_000 });
  const warnings = JSON.parse(out);
  assert.equal(warnings.length, 1);
  const [code, message] = warnings[0];
  assert.equal(code, 'SYSTEM_PROXY_FETCH_UNUSABLE_VARIABLE');
  assert.match(message, /https_proxy/);
  assert.doesNotMatch(message, /secret/);
});

test('a dropped *_proxy value is found among the rejected values', () => {
  const kebab = { kind: 'invalid-proxy-endpoint', key: 'https_proxy', value: 'ftp://user:***@127.0.0.1:21' };
  assert.deepEqual(variableRejection({ ...kebab, source: 'environment-variable' }), [
    'invalid-proxy-endpoint from https_proxy: ftp://user:***@127.0.0.1:21',
  ]);
  assert.deepEqual(variableRejection({ ...kebab, source: 'proxy-server', key: null }), []);
});

test('both clients fail the scheme of a *_proxy that does not parse with proxy-watch\'s error', async () => {
  const env = { http_proxy: proxyUrl, https_proxy: 'ftp://user:secret@127.0.0.1:21' };
  const precedence = 'before-system';
  const code = (() => {
    try {
      native.readSync({ env, precedence }).route(tlsUrl('/unusable'));
    } catch (error) {
      return error.code;
    }
  })();
  assert.match(code ?? '', /^ERR_/);
  const failed = (error) => error.code === code && !(error instanceof RouteError);
  const before = originSeen.length;
  const agent = systemProxyAgent({ env, precedence, watch: false });
  try {
    await assert.rejects(httpText(tlsUrl('/unusable'), agent, true), failed);
    assert.equal(await httpText(url('/usable'), agent), 'origin saw /usable');
  } finally {
    agent.destroy();
  }
  const dispatcher = new SystemProxyDispatcher({ env, precedence, watch: false, requestTls: { rejectUnauthorized: false } });
  try {
    await assert.rejects(request(tlsUrl('/unusable'), { dispatcher }), failed);
  } finally {
    await dispatcher.close();
  }
  assert.deepEqual(originSeen.slice(before).map(([path]) => path), ['/usable']);
});

test('http.Agent: a step that cannot connect hands the request to the next', async () => {
  const agent = systemProxyAgent({
    routes: new FixedRoutes({ kind: 'steps', steps: ['http://127.0.0.1:1', proxyUrl] }),
  });
  assert.equal(await httpText(url('/agent-next'), agent), 'origin saw /agent-next');
  assert.deepEqual(proxySeen.at(-1), [url('/agent-next'), 'Basic dXNlcjpwYXNz']);
  agent.destroy();
});

test('http.Agent: a failed proxy does not leave its credentials on a direct request', async () => {
  const agent = systemProxyAgent({
    routes: new FixedRoutes({
      kind: 'steps',
      steps: ['http://user:secret@127.0.0.1:1', 'direct'],
    }),
  });
  const before = proxySeen.length;
  assert.equal(await httpText(url('/agent-direct', 'localhost'), agent), 'origin saw /agent-direct');
  assert.equal(proxySeen.length, before);
  assert.equal(originSeen.at(-1)[1], undefined);
  agent.destroy();
});

test('http.Agent: a proxy that fails before the request is ended leaves no credentials on it', async () => {
  const agent = systemProxyAgent({
    routes: new FixedRoutes({
      kind: 'steps',
      steps: ['http://user:secret@127.0.0.1:1', 'direct'],
    }),
  });
  const text = await new Promise((resolve, reject) => {
    const req = http.request(url('/agent-unended', 'localhost'), { agent, method: 'POST' }, (res) => {
      let body = '';
      res.on('data', (chunk) => (body += chunk));
      res.on('end', () => resolve(body));
    });
    req.on('error', reject);
    setTimeout(() => req.end('late'), 200);
  });
  assert.equal(text, 'origin saw /agent-unended');
  assert.deepEqual(originSeen.at(-1), ['/agent-unended', undefined, 'late']);
  agent.destroy();
});

test('fetch: a failed proxy does not leave its credentials on a direct request', async () => {
  const dispatcher = new SystemProxyDispatcher({
    routes: new FixedRoutes({
      kind: 'steps',
      steps: ['http://user:secret@127.0.0.1:1', 'direct'],
    }),
  });
  const before = proxySeen.length;
  const response = await fetch(url('/fetch-direct', 'localhost'), { dispatcher });
  assert.equal(await response.text(), 'origin saw /fetch-direct');
  assert.equal(proxySeen.length, before);
  assert.equal(originSeen.at(-1)[1], undefined);
  await dispatcher.close();
});

test('http.Agent: a failed proxy hands the next step the request as it was written', async () => {
  const agent = systemProxyAgent({
    routes: new FixedRoutes({
      kind: 'steps',
      steps: ['http://user:secret@127.0.0.1:1', 'direct'],
    }),
  });
  const text = await new Promise((resolve, reject) => {
    const req = http.request(url('/agent-post', 'localhost'), { agent, method: 'POST' }, (res) => {
      let text = '';
      res.on('data', (chunk) => (text += chunk));
      res.on('end', () => resolve(text));
    });
    req.on('error', reject);
    req.end('payload');
  });
  assert.equal(text, 'origin saw /agent-post');
  assert.deepEqual(originSeen.at(-1), ['/agent-post', undefined, 'payload']);
  agent.destroy();
});

test('http.Agent: a proxy before the last step is dialled once', async () => {
  const agent = systemProxyAgent({
    routes: new FixedRoutes({ kind: 'steps', steps: [proxyUrl, 'direct'] }),
  });
  const before = proxyConnections;
  assert.equal(await httpText(url('/agent-once'), agent), 'origin saw /agent-once');
  assert.equal(proxyConnections - before, 1);
  agent.destroy();
});

test('http.Agent: a request in flight survives a change of settings', async () => {
  const routes = new FixedRoutes({ kind: 'steps', steps: ['direct'] });
  const agent = systemProxyAgent({ routes });
  const slow = httpText(url('/agent/slow', 'localhost'), agent);
  await answering('/agent/slow');
  routes.generation = 1;
  assert.equal(await httpText(url('/agent-after', 'localhost'), agent), 'origin saw /agent-after');
  assert.equal(await slow, 'origin saw /agent/slow');
  assert.ok(await closesWithin(slowSockets.get('/agent/slow'), 2_000));
  agent.destroy();
});

test('http.Agent: a bypassed destination goes direct', async () => {
  const agent = systemProxyAgent({ env, precedence: 'before-system' });
  const before = proxySeen.length;
  assert.equal(await httpText(url('/agent-bypass', 'localhost'), agent), 'origin saw /agent-bypass');
  assert.equal(proxySeen.length, before);
  agent.destroy();
});

test('http.Agent: a PAC route no engine ran fails rather than going direct', async () => {
  const before = originSeen.length;
  const agent = systemProxyAgent({ routes: new FixedRoutes({ kind: 'pac' }) });
  await assert.rejects(httpText(url('/agent-pac', 'localhost'), agent), (error) => {
    assert.equal(error.code, 'ERR_PROXY_ROUTE');
    return true;
  });
  assert.equal(originSeen.length, before);
  agent.destroy();
});

test('http.Agent: an https request falls through a proxy that cannot connect', async () => {
  const agent = systemProxyAgent({
    routes: new FixedRoutes({ kind: 'steps', steps: ['http://127.0.0.1:1', connectProxyUrl] }),
  });
  const tunnels = connectSeen.length;
  assert.equal(await httpText(tlsUrl('/agent-https-next'), agent, true), 'origin saw /agent-https-next');
  assert.deepEqual(connectSeen.slice(tunnels), [[`origin.test:${tlsPort}`, 'Basic dXNlcjpwYXNz']]);
  agent.destroy();
});

test('a reset after the proxy answers CONNECT keeps an https request on that step', async (t) => {
  const reset = [];
  const resetting = await listen(
    http.createServer().on('connect', (req, socket) => {
      socket.write('HTTP/1.1 200 Connection Established\r\n\r\n');
      socket.once('data', () => {
        reset.push(req.url);
        socket.resetAndDestroy();
      });
    }),
  );
  t.after(() => resetting.close());
  const steps = [`http://127.0.0.1:${resetting.address().port}`, connectProxyUrl];
  const tunnels = connectSeen.length;
  const agent = systemProxyAgent({ routes: new FixedRoutes({ kind: 'steps', steps }) });
  await assert.rejects(httpText(tlsUrl('/agent-reset-tunnel'), agent, true), { code: 'ECONNRESET' });
  agent.destroy();
  assert.equal(reset.length, 1);
  const dispatcher = new SystemProxyDispatcher({
    routes: new FixedRoutes({ kind: 'steps', steps }),
    requestTls: { rejectUnauthorized: false },
  });
  await assert.rejects(fetch(tlsUrl('/reset-tunnel'), { dispatcher }));
  await dispatcher.close();
  assert.equal(reset.length, 2);
  assert.equal(connectSeen.length, tunnels);
});

test('http.Agent: cancelling with a reason that is not an object during the TLS handshake through a tunnel rejects only that request', async (t) => {
  let handshake;
  const helloSeen = new Promise((resolve) => (handshake = resolve));
  const stalling = await listen(
    http.createServer().on('connect', (req, socket) => {
      socket.write('HTTP/1.1 200 Connection Established\r\n\r\n');
      socket.once('data', () => handshake());
      socket.on('error', () => {});
    }),
  );
  t.after(() => stalling.close());
  const agent = systemProxyAgent({
    routes: new FixedRoutes({ kind: 'steps', steps: [`http://127.0.0.1:${stalling.address().port}`] }),
  });
  const req = https.request(tlsUrl('/agent-cancel-handshake'), { agent, rejectUnauthorized: false });
  const failed = once(req, 'error');
  req.end();
  await helloSeen;
  req.destroy('cancelled');
  const [reason] = await failed;
  assert.equal(reason, 'cancelled');
  await tick();
  agent.destroy();
});

test('http.Agent: a request whose route was read before a change reads it again', async () => {
  const routes = new GatedRoutes({ kind: 'steps', steps: [proxyUrl] }, '/agent-gen-old');
  const agent = systemProxyAgent({ routes });
  const old = httpText(url('/agent-gen-old'), agent);
  await tick();
  routes.generation = 1;
  assert.equal(await httpText(url('/agent-gen-new'), agent), 'origin saw /agent-gen-new');
  routes.release();
  assert.equal(await old, 'origin saw /agent-gen-old');
  assert.equal(routes.reads, 3);
  agent.destroy();
});

const withinMs = (promise, ms) =>
  Promise.race([promise.then(() => true), new Promise((resolve) => setTimeout(() => resolve(false), ms).unref())]);

test('http.Agent: destroying a request ends its wait for the route', async () => {
  const routes = new GatedRoutes({ kind: 'steps', steps: [proxyUrl] }, '/agent-held');
  const agent = systemProxyAgent({ routes });
  const req = http.get(url('/agent-held'), { agent }).on('error', () => {});
  const closed = new Promise((resolve) => req.once('close', resolve));
  await tick();
  req.destroy();
  assert.ok(await withinMs(closed, 2_000));
  routes.release();
  agent.destroy();
});

test('http.Agent: destroy ends a request waiting for its route', async () => {
  const routes = new GatedRoutes({ kind: 'steps', steps: [proxyUrl] }, '/agent-held');
  const agent = systemProxyAgent({ routes });
  const failed = httpText(url('/agent-held'), agent).catch((error) => error);
  await tick();
  agent.destroy();
  assert.ok(await withinMs(failed, 2_000));
  assert.equal((await failed).code, 'ERR_PROXY_CLOSED');
  routes.release();
});

test('fetch: destroy ends a request waiting for its route', async () => {
  const routes = new GatedRoutes({ kind: 'steps', steps: [proxyUrl] }, '/held');
  const dispatcher = new SystemProxyDispatcher({ routes });
  const failed = fetch(url('/held'), { dispatcher }).catch((error) => error);
  await tick();
  const closing = dispatcher.close();
  await dispatcher.destroy();
  assert.ok(await withinMs(failed, 2_000));
  assert.equal((await failed).cause.code, 'ERR_PROXY_CLOSED');
  assert.ok(await withinMs(closing, 2_000));
  routes.release();
});

test('http.Agent: destroy refuses a later request', async () => {
  const agent = systemProxyAgent({ env, precedence: 'before-system' });
  agent.destroy();
  await assert.rejects(httpText(url('/agent-closed'), agent), (error) => {
    assert.equal(error.code, 'ERR_PROXY_CLOSED');
    return true;
  });
});

test('fetch: an https request falls through a proxy that cannot connect', async () => {
  const dispatcher = new SystemProxyDispatcher({
    routes: new FixedRoutes({ kind: 'steps', steps: ['http://127.0.0.1:1', connectProxyUrl] }),
    requestTls: { rejectUnauthorized: false },
  });
  const tunnels = connectSeen.length;
  const response = await fetch(tlsUrl('/https-next'), { dispatcher });
  assert.equal(await response.text(), 'origin saw /https-next');
  assert.deepEqual(connectSeen.slice(tunnels), [[`origin.test:${tlsPort}`, 'Basic dXNlcjpwYXNz']]);
  await dispatcher.close();
});

test('fetch: a request whose route was read before a change reads it again', async () => {
  const routes = new GatedRoutes({ kind: 'steps', steps: [proxyUrl] }, '/gen-old');
  const dispatcher = new SystemProxyDispatcher({ routes });
  const old = fetch(url('/gen-old'), { dispatcher });
  await tick();
  routes.generation = 1;
  assert.equal(await (await fetch(url('/gen-new'), { dispatcher })).text(), 'origin saw /gen-new');
  routes.release();
  assert.equal(await (await old).text(), 'origin saw /gen-old');
  assert.equal(routes.reads, 3);
  await dispatcher.close();
});

test('a route that keeps changing is read a bounded number of times', async () => {
  const routes = new (class extends FixedRoutes {
    async route() {
      this.generation += 1;
      return this.fixed;
    }
  })({ kind: 'steps', steps: ['direct'] });
  assert.deepEqual(await routes.resolve('http://x.test/', () => true), {
    steps: ['direct'],
    generation: 2,
  });
  assert.equal(routes.generation, 3);
});

test('fetch: a request in flight survives a change of settings', async () => {
  const routes = new FixedRoutes({ kind: 'steps', steps: ['direct'] });
  const dispatcher = new SystemProxyDispatcher({ routes });
  const slow = fetch(url('/fetch/slow', 'localhost'), { dispatcher }).then((r) => r.text());
  await answering('/fetch/slow');
  routes.generation = 1;
  assert.equal(await (await fetch(url('/fetch-after', 'localhost'), { dispatcher })).text(), 'origin saw /fetch-after');
  assert.equal(await slow, 'origin saw /fetch/slow');
  assert.ok(await closesWithin(slowSockets.get('/fetch/slow'), 2_000));
  await dispatcher.close();
});

test('fetch: an HTTP/2 WebSocket survives a change of settings', async (t) => {
  const { key, cert } = selfSigned('localhost');
  const trusted = tls.getCACertificates('default');
  tls.setDefaultCACertificates([...trusted, cert]);
  t.after(() => tls.setDefaultCACertificates(trusted));
  const server = await listen(
    http2.createSecureServer({ key, cert, settings: { enableConnectProtocol: true } }).on('stream', (stream, headers) => {
      stream.respond({ ':status': 200 });
      if (headers[':method'] === 'CONNECT') stream.on('data', (chunk) => stream.write(`echo ${chunk}`));
      else stream.end('plain');
    }),
  );
  t.after(() => server.close());
  const origin = `https://localhost:${server.address().port}`;
  const routes = new FixedRoutes({ kind: 'steps', steps: ['direct'] });
  const dispatcher = new SystemProxyDispatcher({ routes, allowH2: true });
  const { socket } = await dispatcher.upgrade({ origin, path: '/ws', protocol: 'websocket' });
  const echo = (text) => (socket.write(text), once(socket, 'data').then(([chunk]) => String(chunk)));
  assert.equal(await echo('before'), 'echo before');
  routes.generation = 1;
  assert.equal(await (await request(`${origin}/plain`, { dispatcher })).body.text(), 'plain');
  assert.equal(await echo('after'), 'echo after');
  socket.destroy();
  await dispatcher.destroy();
});

test('fetch: close waits for the requests already taken', async () => {
  const routes = new GatedRoutes({ kind: 'steps', steps: ['direct'] }, '/held');
  const dispatcher = new SystemProxyDispatcher({ routes });
  const order = [];
  const slow = fetch(url('/close/slow', 'localhost'), { dispatcher })
    .then((r) => r.text())
    .then((text) => order.push('slow') && text);
  await answering('/close/slow');
  routes.generation = 1;
  const held = fetch(url('/held', 'localhost'), { dispatcher })
    .then((r) => r.text())
    .then((text) => order.push('held') && text);
  await tick();
  const closing = dispatcher.close().then(() => order.push('closed'));
  assert.equal(dispatcher.close(), dispatcher.close());
  routes.release();
  await Promise.all([slow, held, closing]);
  assert.equal(await held, 'origin saw /held');
  assert.equal(await slow, 'origin saw /close/slow');
  assert.equal(order.at(-1), 'closed');
});

test('fetch: close settles while an agent a change replaced is being destroyed', async (t) => {
  const routes = new FixedRoutes({ kind: 'steps', steps: ['direct'] });
  const dispatcher = new SystemProxyDispatcher({ routes });
  let closing;
  const destroy = Agent.prototype.destroy;
  t.mock.method(Agent.prototype, 'destroy', function (...args) {
    const result = destroy.apply(this, args);
    if (this.destroyed) closing ??= dispatcher.close();
    return result;
  });
  const slow = fetch(url('/destroying/slow', 'localhost'), { dispatcher }).then((r) => r.text());
  await answering('/destroying/slow');
  routes.generation = 1;
  assert.equal(await (await fetch(url('/destroying-after', 'localhost'), { dispatcher })).text(), 'origin saw /destroying-after');
  assert.equal(await slow, 'origin saw /destroying/slow');
  while (!closing) await tick();
  await closing;
});

test('fetch: close and destroy take a callback', async () => {
  const dispatcher = new SystemProxyDispatcher({ routes: new FixedRoutes({ kind: 'steps', steps: ['direct'] }) });
  await new Promise((resolve, reject) => dispatcher.close((error) => (error ? reject(error) : resolve())));
  const other = new SystemProxyDispatcher({ routes: new FixedRoutes({ kind: 'steps', steps: ['direct'] }) });
  await new Promise((resolve, reject) => other.destroy((error) => (error ? reject(error) : resolve())));
  const third = new SystemProxyDispatcher({ routes: new FixedRoutes({ kind: 'steps', steps: ['direct'] }) });
  const reason = new Error('gone');
  await new Promise((resolve, reject) => third.destroy(reason, (error) => (error ? reject(error) : resolve())));
  await assert.rejects(request(url('/destroyed', 'localhost'), { dispatcher: third }), (error) => {
    assert.equal(error.code, 'ERR_PROXY_CLOSED');
    return true;
  });
});

test('watchError is the routes error', async () => {
  const routes = new FixedRoutes({ kind: 'steps', steps: ['direct'] });
  const agent = systemProxyAgent({ routes });
  const dispatcher = new SystemProxyDispatcher({ routes });
  try {
    assert.equal(agent.watchError, null);
    assert.equal(dispatcher.watchError, null);
    routes.error = new Error('the watch stopped');
    assert.equal(agent.watchError, routes.error);
    assert.equal(dispatcher.watchError, routes.error);
  } finally {
    agent.destroy();
    await dispatcher.close();
  }
});

test('decodeUserinfo keeps a run of escapes that does not decode and decodes every other run', () => {
  assert.equal(decodeUserinfo('p%zz'), 'p%zz');
  assert.equal(decodeUserinfo('a%20b%zz%41'), 'a b%zzA');
  assert.equal(decodeUserinfo('%ff%41'), '%ff%41');
  assert.equal(decodeUserinfo('%E2%82%AC'), '€');
});

test('parseChallenge reads parameters, and a long run with no = in linear time', () => {
  assert.deepEqual(
    [...parseChallenge('Basic realm="a, b", charset=UTF-8,x="q\\"t"').params],
    [['realm', 'a, b'], ['charset', 'UTF-8'], ['x', 'q"t']],
  );
  assert.equal(parseChallenge('Negotiate abc==').token68, 'abc==');
  const started = performance.now();
  assert.deepEqual([...parseChallenge(`Basic ${'a'.repeat(64 * 1024)}!`).params], []);
  assert.ok(performance.now() - started < 1_000, `${performance.now() - started} ms`);
});

test('withValidEscapes hands a SOCKS agent credentials decodeURIComponent reads as written', () => {
  const step = withValidEscapes('socks5h://u%zz:p%20x%zz@proxy.example:1080');
  const url = new URL(step);
  assert.equal(decodeURIComponent(url.username), 'u%zz');
  assert.equal(decodeURIComponent(url.password), 'p x%zz');
  assert.equal(url.host, 'proxy.example:1080');
  assert.equal(withValidEscapes('socks5://proxy.example:1080'), 'socks5://proxy.example:1080');
});

test('Routes.passwordState answers a step whose user name has a malformed escape', () => {
  const routes = new Routes({
    env: { http_proxy: 'http://u%zz@proxy.example:8080' },
    precedence: 'before-system',
    watch: false,
  });
  assert.equal(routes.passwordState('http://u%zz@proxy.example:8080/'), 'absent');
  routes.close();
});

test('Routes sends what bypass lists direct, ahead of the settings', async () => {
  const routes = new Routes({
    env: { https_proxy: 'http://proxy.example:3128' },
    precedence: 'before-system',
    watch: false,
    bypass: '.corp.example,10.0.0.0/8',
  });
  const steps = async (url) => (await routes.resolve(url, () => true)).steps;
  assert.deepEqual(await steps('https://api.corp.example/'), ['direct']);
  assert.deepEqual(await steps('https://10.1.2.3/'), ['direct']);
  assert.deepEqual(await steps('https://a.example/'), ['http://proxy.example:3128/']);
  routes.close();
  assert.throws(() => new Routes({ env: {}, watch: false, bypass: '[::1' }), { code: 'ERR_INVALID_ARG_VALUE' });
  assert.throws(() => new Routes({ env: {}, watch: false, bypass: 5 }), { code: 'ERR_INVALID_ARG_VALUE' });
});

test("Routes with precedence 'only' reads env alone, once", async () => {
  const routes = new Routes({ env: { https_proxy: 'http://proxy.example:3128', no_proxy: '<local>' }, precedence: 'only' });
  const steps = async (url) => (await routes.resolve(url, () => true)).steps;
  assert.deepEqual(await steps('https://a.example/'), ['http://proxy.example:3128/']);
  assert.deepEqual(await steps('https://intranet/'), ['direct']);
  assert.equal(routes.current().snapshot.diagnostics().osReadable, false);
  assert.equal(routes.generation, 0);
  routes.close();
  assert.throws(() => new Routes({ env: {}, precedence: 'only', watch: true }), { code: 'ERR_INVALID_ARG_VALUE' });
});

test("Routes with precedence 'only' checks bypass and PAC options without reading the OS", () => {
  const readSync = native.readSync;
  let probes = [];
  native.readSync = (options) => {
    if (options?.env?.all_proxy === 'http://options.invalid') probes.push(options.precedence);
    if (options?.precedence !== 'only') {
      throw Object.assign(new Error('running inside a flatpak sandbox'), { code: 'ERR_SANDBOXED' });
    }
    return readSync.call(native, options);
  };
  try {
    const env = { https_proxy: 'http://proxy.example:3128' };
    new Routes({ env, precedence: 'only', bypass: 'localhost' }).close();
    assert.deepEqual(probes, ['only']);
    probes = [];
    new Routes({ env, precedence: 'only', pac: 'none' }).close();
    assert.deepEqual(probes, ['only']);
    probes = [];
    assert.throws(() => new Routes({ env, precedence: 'before-system', watch: false, bypass: 'localhost' }), {
      code: 'ERR_SANDBOXED',
    });
    assert.deepEqual(probes, ['before-system']);
  } finally {
    native.readSync = readSync;
  }
});

test("Routes runs a PAC configuration from autoConfig, a script or a file it fetches", async () => {
  const script = 'function FindProxyForURL(url, host) { return "PROXY pac.example:8080"; }';
  const inline = new Routes({ precedence: 'only', autoConfig: { script }, pac: 'quickjs' });
  assert.deepEqual((await inline.resolve('https://a.example/', () => true)).steps, ['http://pac.example:8080/']);
  inline.close();
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'autoconfig-'));
  const file = path.join(dir, 'proxy.pac');
  await fs.writeFile(file, script);
  try {
    const fetched = new Routes({ precedence: 'only', autoConfig: { url: pathToFileURL(file).href }, pac: 'quickjs' });
    assert.deepEqual((await fetched.resolve('https://a.example/', () => true)).steps, ['http://pac.example:8080/']);
    fetched.close();
  } finally {
    await fs.rm(dir, { recursive: true, force: true });
  }
});

test("Routes refuses autoConfig without precedence 'only'", () => {
  const autoConfig = { script: 'function FindProxyForURL() { return "DIRECT"; }' };
  for (const precedence of [undefined, 'before-system', 'ignore']) {
    assert.throws(() => new Routes({ env: {}, watch: false, precedence, autoConfig }), { code: 'ERR_INVALID_ARG_VALUE' }, String(precedence));
  }
});

test('passwordStates keys each manual proxy with a user name as a route step is keyed', () => {
  const use = (host, port, username, passwordState) => ({ kind: 'use', scheme: 'http', host, port, username, password: null, passwordState });
  const manual = (proxies) => ({ effective: 'manual', sources: [{ source: 'env', effective: 'manual', settings: { manual: { proxies } } }] });
  const states = passwordStates(
    manual({
      http: use('proxy.example', 8080, 'alice', 'in-keychain'),
      https: use('[2001:db8::1]', 443, 'bob', 'not-read'),
      socks: use('socks.example', 1080, null, null),
    }),
  );
  assert.deepEqual([...states], [
    ['proxy.example:8080|alice', 'in-keychain'],
    ['2001:db8::1:443|bob', 'not-read'],
  ]);
  const twice = (http, https) =>
    passwordStates(manual({ http: use('proxy.example', 8080, 'alice', http), https: use('proxy.example', 8080, 'alice', https) }));
  assert.deepEqual([...twice('present', 'present')], [['proxy.example:8080|alice', 'present']]);
  assert.equal(twice('present', 'in-keychain').size, 0);
  assert.equal(twice('in-keychain', 'present').size, 0);
  assert.equal(passwordStates(undefined).size, 0);
});

test('passwordStates reads the first source when its manual proxies are in effect', () => {
  const use = (host, port, username, passwordState) => ({ kind: 'use', scheme: 'http', host, port, username, password: null, passwordState });
  const snapshot = (effective, proxies) => ({
    effective,
    sources: [
      { source: 'env', effective, settings: { autoDetect: effective === 'auto-detect', pac: null, manual: { proxies } }, rejected: [] },
      { source: 'registry', effective: 'manual', settings: { autoDetect: false, pac: null, manual: { proxies: { all: use('other.example', 1, 'carol', 'present') } } }, rejected: [] },
    ],
  });
  const proxies = { http: use('proxy.example', 8080, 'alice', 'in-keychain'), socks: use('socks.example', 1080, null, null) };
  assert.deepEqual([...passwordStates(snapshot('manual', proxies))], [['proxy.example:8080|alice', 'in-keychain']]);
  assert.equal(passwordStates(snapshot('auto-detect', proxies)).size, 0);
  assert.equal(passwordStates({ effective: 'direct', sources: [] }).size, 0);
});

test('Routes.passwordState reads the state of the step a route names', () => {
  const routes = new Routes({
    env: { http_proxy: 'http://alice@[::1]:8080', https_proxy: 'http://bob:pw@proxy.example' },
    precedence: 'before-system',
    watch: false,
  });
  assert.equal(routes.passwordState('http://alice@[::1]:8080/'), 'absent');
  assert.equal(routes.passwordState('http://bob:pw@proxy.example/'), 'present');
  assert.equal(routes.passwordState('http://[::1]:8080/'), null);
  assert.equal(routes.passwordState('http://carol@[::1]:8080/'), null);
  assert.equal(routes.passwordState('direct'), null);
  routes.close();
});

test('a route with no PAC mode is answered without routeAsync', async () => {
  const routes = new Routes({ env: {}, precedence: 'ignore', watch: false });
  const calls = [];
  const snapshot = (kind) => ({
    route: () => (calls.push('route'), { kind, steps: kind === 'steps' ? ['direct'] : null }),
    routeAsync: async () => (calls.push('routeAsync'), { kind: 'steps', steps: ['direct'] }),
  });
  await routes.route(snapshot('steps'), 'http://a.example/');
  assert.deepEqual(calls.splice(0), ['route']);
  await routes.route(snapshot('pac'), 'http://a.example/');
  assert.deepEqual(calls.splice(0), ['route', 'routeAsync']);
  routes.close();
});

test('the PAC options reach routeAsync, and pac none runs no engine', async () => {
  const calls = [];
  const snapshot = {
    route: () => ({ kind: 'pac', steps: null }),
    routeAsync: async (...args) => (calls.push(args), { kind: 'steps', steps: ['direct'] }),
  };
  const policy = { myIpAddress: '192.0.2.7' };
  const options = { env: {}, precedence: 'ignore', watch: false, policy };
  const routes = new Routes({ ...options, pac: 'native', script: 'function F(){}', wpad: true });
  await routes.route(snapshot, 'http://a.example/');
  assert.deepEqual(calls, [['http://a.example/', { pac: 'native', script: 'function F(){}', wpad: true, policy }]]);
  routes.close();
  const none = new Routes({ ...options, pac: 'none' });
  const route = await none.route(snapshot, 'http://a.example/');
  assert.equal(calls.length, 1);
  assert.throws(() => usableSteps(route, () => true), RouteError);
  none.close();
});

const pacSnapshot = (pacUrl, steps = (script) => [`http://${script}:8080`]) => ({
  route: () => ({ kind: 'pac', engine: 'none', pacUrl }),
  routeAsync: async (_url, options) =>
    options.script === undefined
      ? { kind: 'pac', engine: 'none', pacUrl }
      : { kind: 'steps', engine: 'quickjs', steps: steps(options.script) },
  diagnostics: () => ({ rejected: [] }),
});

async function pacServer(t, answers) {
  const asked = [];
  const authorizations = [];
  const server = await listen(
    http.createServer((req, res) => {
      asked.push(req.url);
      authorizations.push(req.headers.authorization);
      const answer = answers[req.url];
      if (answer === 'hold') return;
      const [status, body, headers] = answer ?? [404, ''];
      res.writeHead(status, headers).end(body);
    }),
  );
  t.after(() => (server.closeAllConnections(), server.close()));
  return { asked, authorizations, base: `http://127.0.0.1:${server.address().port}` };
}

const pacRoutes = (t, options = {}) => {
  const routes = new Routes({ env: {}, precedence: 'ignore', watch: false, ...options });
  t.after(() => routes.close());
  return routes;
};

async function pacFile(t, body) {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'pac-'));
  t.after(() => fs.rm(dir, { recursive: true }));
  const file = path.join(dir, 'proxy.pac');
  await fs.writeFile(file, body);
  return pathToFileURL(file).href;
}

test('a script named by URL is fetched once per generation and run', async (t) => {
  const pac = await pacServer(t, { '/a.pac': [200, 'from-a'] });
  const routes = pacRoutes(t);
  const snapshot = pacSnapshot(`${pac.base}/a.pac`);
  const routed = await Promise.all([1, 2, 3].map(() => routes.route(snapshot, 'http://a.example/')));
  assert.deepEqual(routed.map((route) => route.steps), Array(3).fill(['http://from-a:8080']));
  await routes.route(snapshot, 'http://a.example/');
  assert.deepEqual(pac.asked, ['/a.pac']);
  routes.generation += 1;
  await routes.route(snapshot, 'http://a.example/');
  assert.deepEqual(pac.asked, ['/a.pac', '/a.pac']);
});

test('a script URL whose password holds a stray % is fetched with it', async (t) => {
  const pac = await pacServer(t, { '/a.pac': [200, 'from-a'] });
  const route = await pacRoutes(t).route(pacSnapshot(pac.base.replace('//', '//u:100%@') + '/a.pac'), 'http://a.example/');
  assert.deepEqual(route.steps, ['http://from-a:8080']);
  assert.deepEqual(pac.authorizations, [`Basic ${Buffer.from('u:100%').toString('base64')}`]);
});

test('a script named by a file URL is read', async (t) => {
  const route = await pacRoutes(t).route(pacSnapshot(await pacFile(t, 'from-file')), 'http://a.example/');
  assert.deepEqual(route.steps, ['http://from-file:8080']);
});

test('a redirect is followed, but not to a file URL nor past five', async (t) => {
  const pac = await pacServer(t, {
    '/moved.pac': [302, '', { location: '/a.pac' }],
    '/a.pac': [200, 'from-a'],
    '/to-file.pac': [302, '', { location: await pacFile(t, 'from-file') }],
    '/loop.pac': [302, '', { location: '/loop.pac' }],
  });
  const routes = pacRoutes(t);
  const route = await routes.route(pacSnapshot(`${pac.base}/moved.pac`), 'http://a.example/');
  assert.deepEqual(route.steps, ['http://from-a:8080']);
  for (const name of ['to-file', 'loop']) {
    await assert.rejects(routes.route(pacSnapshot(`${pac.base}/${name}.pac`), 'http://a.example/'), RouteError, name);
  }
  assert.equal(pac.asked.filter((url) => url === '/loop.pac').length, 6);
});

test('a redirect from https: to http: is not followed', { skip: typeof tls.setDefaultCACertificates !== 'function' }, async (t) => {
  const plain = await pacServer(t, { '/a.pac': [200, 'from-plain'] });
  const { key, cert } = selfSigned('pac.test', { ips: ['127.0.0.1'] });
  const secure = await listen(
    https.createServer({ key, cert }, (req, res) => {
      const location = req.url === '/down.pac' ? `${plain.base}/a.pac` : '/a.pac';
      if (req.url === '/a.pac') res.end('from-secure');
      else res.writeHead(302, { location }).end();
    }),
  );
  const defaults = tls.getCACertificates('default');
  tls.setDefaultCACertificates([...defaults, cert]);
  t.after(() => (tls.setDefaultCACertificates(defaults), secure.closeAllConnections(), secure.close()));
  const base = `https://127.0.0.1:${secure.address().port}`;
  const routes = pacRoutes(t);
  const route = await routes.route(pacSnapshot(`${base}/up.pac`), 'http://a.example/');
  assert.deepEqual(route.steps, ['http://from-secure:8080']);
  await assert.rejects(routes.route(pacSnapshot(`${base}/down.pac`), 'http://a.example/'), RouteError);
  assert.deepEqual(plain.asked, []);
});

test('a script that cannot be fetched is a RouteError, tried again by the next request', async (t) => {
  const pac = await pacServer(t, { '/big.pac': [200, 'x'.repeat((1 << 20) + 1)] });
  const routes = pacRoutes(t);
  for (const url of [`${pac.base}/missing.pac`, `${pac.base}/missing.pac`, `${pac.base}/big.pac`, 'ftp://127.0.0.1/a.pac']) {
    await assert.rejects(
      routes.route(pacSnapshot(url), 'http://a.example/'),
      (error) => error instanceof RouteError && error.cause instanceof Error,
      url,
    );
  }
  assert.deepEqual(pac.asked, ['/missing.pac', '/missing.pac', '/big.pac']);
});

test('a fetched script that fails to run is fetched again, at most every 5 s', async (t) => {
  const answers = { '/proxy.pac': [200, '<html>Sign in</html>'] };
  const pac = await pacServer(t, answers);
  t.mock.timers.enable({ apis: ['Date'], now: 1_000_000 });
  const snapshot = pacSnapshot(`${pac.base}/proxy.pac`, (script) => {
    if (script.startsWith('<')) throw Object.assign(new Error('the PAC script failed to load'), { code: 'ERR_PAC_EVALUATION' });
    return [`http://${script}:8080`];
  });
  const routes = pacRoutes(t);
  for (let i = 0; i < 3; i += 1) {
    await assert.rejects(routes.route(snapshot, 'http://a.example/'), { code: 'ERR_PAC_EVALUATION' });
  }
  assert.equal(pac.asked.length, 1);
  answers['/proxy.pac'] = [200, 'from-server'];
  t.mock.timers.tick(4_999);
  await assert.rejects(routes.route(snapshot, 'http://a.example/'), { code: 'ERR_PAC_EVALUATION' });
  assert.equal(pac.asked.length, 1);
  t.mock.timers.tick(1);
  assert.deepEqual((await routes.route(snapshot, 'http://a.example/')).steps, ['http://from-server:8080']);
  assert.equal(pac.asked.length, 2);
  t.mock.timers.tick(60_000);
  await routes.route(snapshot, 'http://a.example/');
  assert.equal(pac.asked.length, 2);
});

test('a script is asked for uncoded, and one sent compressed is a RouteError', async (t) => {
  const asked = [];
  const server = await listen(
    http.createServer((req, res) => {
      asked.push(req.headers['accept-encoding']);
      if (req.url === '/plain.pac') return res.end('from-plain');
      res.writeHead(200, { 'content-encoding': req.url === '/gzip.pac' ? 'gzip' : 'Identity ' }).end(zlib.gzipSync('from-gzip'));
    }),
  );
  t.after(() => server.close());
  const base = `http://127.0.0.1:${server.address().port}`;
  const routes = pacRoutes(t);
  const plain = await routes.route(pacSnapshot(`${base}/plain.pac`), 'http://a.example/');
  assert.deepEqual(plain.steps, ['http://from-plain:8080']);
  await assert.rejects(routes.route(pacSnapshot(`${base}/gzip.pac`), 'http://a.example/'), (error) => /gzip/.test(error.cause?.message));
  await routes.route(pacSnapshot(`${base}/identity.pac`), 'http://a.example/');
  assert.deepEqual(asked, ['identity', 'identity', 'identity']);
});

test('a script that is over the limit once read as UTF-8 is a RouteError', async (t) => {
  const pac = await pacServer(t, { '/latin1.pac': [200, Buffer.alloc(400 * 1024, 0xe9)] });
  await assert.rejects(
    pacRoutes(t).route(pacSnapshot(`${pac.base}/latin1.pac`), 'http://a.example/'),
    (error) => error instanceof RouteError && /UTF-8/.test(error.cause?.message),
  );
});

test('a script of exactly the limit is run', async (t) => {
  const pac = await pacServer(t, { '/full.pac': [200, 'x'.repeat(1 << 20)] });
  const route = await pacRoutes(t).route(pacSnapshot(`${pac.base}/full.pac`, (script) => [`direct-${script.length}`]), 'http://a.example/');
  assert.deepEqual(route.steps, [`direct-${1 << 20}`]);
});

test('pac native and a caller script fetch nothing', async (t) => {
  const pac = await pacServer(t, { '/a.pac': [200, 'from-a'] });
  const snapshot = pacSnapshot(`${pac.base}/a.pac`);
  await pacRoutes(t, { pac: 'native' }).route(snapshot, 'http://a.example/');
  await pacRoutes(t, { script: 'mine' }).route(snapshot, 'http://a.example/');
  assert.deepEqual(pac.asked, []);
});

test('a PAC fetch that fails names the URL without its user name, password or query', async (t) => {
  const routes = pacRoutes(t);
  const error = await routes
    .route(pacSnapshot('http://alice:hunter2@127.0.0.1:1/proxy.pac?token=t0ken#frag'), 'http://a.example/')
    .then(() => assert.fail('a route was given'), (e) => e);
  assert.ok(error instanceof RouteError, String(error));
  for (const secret of ['alice', 'hunter2', 't0ken', 'frag']) assert.ok(!error.message.includes(secret), error.message);
  assert.match(error.message, /127\.0\.0\.1:1\/proxy\.pac/);
});

for (const url of ['alice:hunter2@proxy.corp/proxy.pac', 'http://alice:hunter2@[bad/proxy.pac']) {
  test(`a PAC URL of no special scheme, or that does not parse, is not shown: ${url}`, async (t) => {
    const error = await pacRoutes(t)
      .route(pacSnapshot(url), 'http://a.example/')
      .then(() => assert.fail('a route was given'), (e) => e);
    assert.ok(error instanceof RouteError, String(error));
    assert.equal(error.message, 'the PAC script could not be fetched');
    const shown = util.inspect(error, { depth: Infinity, showHidden: true });
    assert.ok(!shown.includes('hunter2'), shown);
  });
}

test('a redirect to a URL that does not parse is not shown', async (t) => {
  const pac = await pacServer(t, { '/moved.pac': [302, '', { location: 'http://alice:hunter2@[bad/proxy.pac?token=t0ken' }] });
  const error = await pacRoutes(t)
    .route(pacSnapshot(`${pac.base}/moved.pac`), 'http://a.example/')
    .then(() => assert.fail('a route was given'), (e) => e);
  assert.ok(error instanceof RouteError, String(error));
  assert.match(error.cause.message, /does not parse/);
  const shown = util.inspect(error, { depth: Infinity, showHidden: true });
  for (const secret of ['hunter2', 't0ken']) assert.ok(!shown.includes(secret), shown);
});

test('close aborts a fetch in flight', async (t) => {
  const pac = await pacServer(t, { '/a.pac': 'hold' });
  const routes = pacRoutes(t);
  const routed = routes.route(pacSnapshot(`${pac.base}/a.pac`), 'http://a.example/');
  while (pac.asked.length === 0) await new Promise((resolve) => setTimeout(resolve, 10));
  routes.close();
  const outcome = await Promise.race([routed.catch((error) => error), new Promise((resolve) => setTimeout(resolve, 2_000, 'pending'))]);
  assert.ok(outcome instanceof RouteError, String(outcome));
});

test('fetch under the dispatcher set globally fetches its own script', async (t) => {
  const pac = await pacServer(t, { '/a.pac': [200, 'unused'] });
  const target = await listen(http.createServer((_req, res) => res.end('reached')));
  t.after(() => target.close());
  const snapshot = pacSnapshot(`${pac.base}/a.pac`, () => ['direct']);
  t.mock.method(native, 'watchSync', () => ({ current: () => snapshot, close() {} }));
  const dispatcher = new SystemProxyDispatcher({ env: {}, precedence: 'ignore' });
  const previous = getGlobalDispatcher();
  setGlobalDispatcher(dispatcher);
  t.after(() => (setGlobalDispatcher(previous), dispatcher.close()));
  const response = await fetch(`http://127.0.0.1:${target.address().port}/`, { signal: AbortSignal.timeout(5_000) });
  assert.equal(await response.text(), 'reached');
  assert.deepEqual(pac.asked, ['/a.pac']);
});

test('close lets a request fetching its PAC script finish, and then closes the watcher', async (t) => {
  let release;
  const asked = [];
  const pac = await listen(
    http.createServer((req, res) => {
      asked.push(req.url);
      release = () => res.end('unused');
    }),
  );
  t.after(() => (pac.closeAllConnections(), pac.close()));
  const target = await listen(http.createServer((_req, res) => res.end('reached')));
  t.after(() => target.close());
  const snapshot = pacSnapshot(`http://127.0.0.1:${pac.address().port}/a.pac`, () => ['direct']);
  let closed = 0;
  t.mock.method(native, 'watchSync', () => ({ current: () => snapshot, close: () => (closed += 1) }));
  const dispatcher = new SystemProxyDispatcher({ env: {}, precedence: 'ignore' });
  const response = fetch(`http://127.0.0.1:${target.address().port}/`, { dispatcher });
  while (asked.length === 0) await new Promise((resolve) => setTimeout(resolve, 10));
  const closing = dispatcher.close();
  assert.equal(closed, 0);
  release();
  assert.equal(await (await response).text(), 'reached');
  await closing;
  assert.equal(closed, 1);
});

test('destroy during a PAC fetch fails the request with ERR_PROXY_CLOSED, on the dispatcher and the agent', async (t) => {
  const asked = [];
  const pac = await listen(http.createServer((req) => asked.push(req.url)));
  t.after(() => (pac.closeAllConnections(), pac.close()));
  const snapshot = pacSnapshot(`http://127.0.0.1:${pac.address().port}/a.pac`, () => ['direct']);
  t.mock.method(native, 'watchSync', () => ({ current: () => snapshot, close() {} }));
  const waitAsked = async (count) => {
    while (asked.length < count) await new Promise((resolve) => setTimeout(resolve, 10));
  };
  const target = await listen(http.createServer((_req, res) => res.end('reached')));
  t.after(() => target.close());
  const url = `http://127.0.0.1:${target.address().port}/`;

  const dispatcher = new SystemProxyDispatcher({ env: {}, precedence: 'ignore' });
  const fetched = fetch(url, { dispatcher }).then(() => assert.fail('answered'), (error) => error);
  await waitAsked(1);
  await dispatcher.destroy();
  assert.equal((await fetched).cause?.code, 'ERR_PROXY_CLOSED');

  const agent = systemProxyAgent({ env: {}, precedence: 'ignore' });
  const requested = new Promise((resolve) => http.get(url, { agent }).on('error', resolve));
  await waitAsked(2);
  agent.destroy();
  assert.equal((await requested).code, 'ERR_PROXY_CLOSED');
});

test('a change the watcher reports moves the generation, and a failed one keeps the snapshot', (t) => {
  let report;
  let closed = 0;
  const first = { name: 'first', diagnostics: () => ({ rejected: [] }) };
  const second = { name: 'second' };
  t.mock.method(native, 'watchSync', (callback) => {
    report = callback;
    return { current: () => first, close: () => (closed += 1) };
  });
  const routes = new Routes({ env: {}, precedence: 'ignore' });
  assert.deepEqual(routes.current(), { snapshot: first, generation: 0 });
  const failure = new Error('re-read failed');
  report(failure);
  assert.deepEqual(routes.current(), { snapshot: first, generation: 0 });
  assert.equal(routes.error, failure);
  report(null, second);
  assert.deepEqual(routes.current(), { snapshot: second, generation: 1 });
  assert.equal(routes.error, null);
  routes.close();
  assert.equal(closed, 1);
});

test('Routes refuses bad PAC options under settings with no PAC, before it watches', (t) => {
  const watched = t.mock.method(native, 'watchSync');
  const env = { http_proxy: 'http://proxy.test:8080' };
  for (const options of [{ pac: 'bogus' }, { pac: 'none', script: 'x' }, { pac: 'quickjs', wpad: true }, { policy: { timeoutMs: 0 } }]) {
    assert.throws(
      () => new Routes({ env, precedence: 'before-system', ...options }),
      (error) => error.code === 'ERR_INVALID_ARG_VALUE',
      JSON.stringify(options),
    );
  }
  assert.equal(watched.mock.callCount(), 0);
  const script = 'function FindProxyForURL() { return "DIRECT"; }';
  new Routes({ env, precedence: 'before-system', watch: false, pac: 'quickjs', script, policy: { timeoutMs: 100 } }).close();
});

test('pollIntervalMs reaches the watcher', () => {
  assert.throws(
    () => new Routes({ env: {}, precedence: 'ignore', pollIntervalMs: -1 }),
    (error) => error.code === 'ERR_INVALID_ARG_VALUE',
  );
});

test('fetch: close refuses a later request', async () => {
  const dispatcher = new SystemProxyDispatcher({ env, precedence: 'before-system' });
  await dispatcher.close();
  await assert.rejects(fetch(url('/closed'), { dispatcher }), (error) => {
    assert.equal(error.cause?.code, 'ERR_PROXY_CLOSED');
    return true;
  });
});

test('http.Agent: a ws: upgrade on a direct route stays plain', async () => {
  for (const steps of [['direct'], ['http://127.0.0.1:1', 'direct', proxyUrl]]) {
    const agent = systemProxyAgent({ routes: new FixedRoutes({ kind: 'steps', steps }) });
    assert.equal(await upgrade(url('/ws', 'localhost'), agent), 101);
    agent.destroy();
  }
});

test('http.Agent: a ws: upgrade through an HTTP proxy is tunnelled', async () => {
  const agent = systemProxyAgent({ routes: new FixedRoutes({ kind: 'steps', steps: [connectProxyUrl] }) });
  for (const value of ['websocket', 'WebSocket', ['h2c', 'websocket']]) {
    for (const array of [false, true]) {
      const before = connectSeen.length;
      assert.equal(await upgrade(url('/ws-proxy'), agent, value, array), 101, `${value}, array ${array}`);
      assert.equal(connectSeen.length, before + 1, `${value}, array ${array}`);
    }
  }
  assert.deepEqual(connectSeen.at(-1), [`origin.test:${port}`, 'Basic dXNlcjpwYXNz']);
  agent.destroy();
});

test('fetch: a ws: upgrade through an HTTP proxy is tunnelled', async () => {
  const dispatcher = new SystemProxyDispatcher({ routes: new FixedRoutes({ kind: 'steps', steps: [connectProxyUrl] }) });
  const before = connectSeen.length;
  const { socket } = await undiciUpgrade(url('/ws-fetch'), { dispatcher, protocol: 'websocket' });
  socket.destroy();
  assert.equal(connectSeen.length, before + 1);
  assert.deepEqual(connectSeen.at(-1), [`origin.test:${port}`, 'Basic dXNlcjpwYXNz']);
  await dispatcher.destroy();
});

test('http.Agent: a CONNECT request through an HTTP proxy is tunnelled', async () => {
  const agent = systemProxyAgent({ routes: new FixedRoutes({ kind: 'steps', steps: [connectProxyUrl] }) });
  const before = connectSeen.length;
  const target = await new Promise((resolve, reject) => {
    http
      .request({ agent, host: 'origin.test', port, method: 'CONNECT', path: 'inner.test:443' })
      .on('connect', (res, socket) => (socket.destroy(), resolve(res.headers['x-target'])))
      .on('response', (res) => reject(new Error(`answered ${res.statusCode}`)))
      .on('error', reject)
      .end();
  });
  assert.equal(target, 'inner.test:443');
  assert.deepEqual(connectSeen.slice(before), [[`origin.test:${port}`, 'Basic dXNlcjpwYXNz']]);
  agent.destroy();
});

test('fetch: a CONNECT request through an HTTP proxy is tunnelled', async () => {
  const dispatcher = new SystemProxyDispatcher({ routes: new FixedRoutes({ kind: 'steps', steps: [connectProxyUrl] }) });
  const before = connectSeen.length;
  const { headers, socket } = await dispatcher.connect({ origin: url(''), path: 'inner.test:443' });
  socket.destroy();
  assert.equal(headers['x-target'], 'inner.test:443');
  assert.deepEqual(connectSeen.slice(before), [[`origin.test:${port}`, 'Basic dXNlcjpwYXNz']]);
  await dispatcher.destroy();
});

class RecordingRoutes extends FixedRoutes {
  urls = [];
  async route(snapshot, target) {
    this.urls.push(target);
    return super.route(snapshot, target);
  }
}

test('http.Agent: the route of a WebSocket upgrade is read for ws: or wss:', async () => {
  const routes = new RecordingRoutes({ kind: 'steps', steps: ['direct'] });
  const agent = systemProxyAgent({ routes });
  try {
    assert.equal(await upgrade(url('/ws-scheme', 'localhost'), agent), 101);
    assert.equal(await upgrade(url('/h2c-scheme', 'localhost'), agent, 'h2c'), 101);
    await new Promise((resolve, reject) =>
      https
        .get(`https://localhost:${tlsPort}/wss-scheme`, {
          agent,
          rejectUnauthorized: false,
          headers: { Connection: 'Upgrade', Upgrade: 'websocket' },
        })
        .on('response', (res) => res.resume().on('end', resolve))
        .on('upgrade', (res, socket) => resolve(socket.destroy()))
        .on('error', reject),
    );
  } finally {
    agent.destroy();
  }
  assert.deepEqual(routes.urls, [
    `ws://localhost:${port}/ws-scheme`,
    `http://localhost:${port}/h2c-scheme`,
    `wss://localhost:${tlsPort}/wss-scheme`,
  ]);
});

test('fetch: the route of a WebSocket upgrade is read for ws: or wss:', async () => {
  const routes = new RecordingRoutes({ kind: 'steps', steps: ['direct'] });
  const dispatcher = new SystemProxyDispatcher({ routes, requestTls: { rejectUnauthorized: false } });
  try {
    for (const protocol of ['websocket', 'h2c']) {
      const { socket } = await undiciUpgrade(url(`/${protocol}-fetch-scheme`, 'localhost'), { dispatcher, protocol });
      socket.destroy();
    }
    await undiciUpgrade(`https://localhost:${tlsPort}/wss-fetch-scheme`, { dispatcher, protocol: 'websocket' }).then(
      ({ socket }) => socket.destroy(),
      () => {},
    );
  } finally {
    await dispatcher.destroy();
  }
  assert.deepEqual(routes.urls, [
    `ws://localhost:${port}/websocket-fetch-scheme`,
    `http://localhost:${port}/h2c-fetch-scheme`,
    `wss://localhost:${tlsPort}/wss-fetch-scheme`,
  ]);
});

test('http.Agent: an https proxy before direct carries the request', async () => {
  const agent = systemProxyAgent({
    routes: new FixedRoutes({ kind: 'steps', steps: [tlsConnectProxyUrl, 'direct'] }),
    rejectUnauthorized: false,
  });
  const tunnels = connectSeen.length;
  assert.equal(await httpText(tlsUrl('/agent-tls-proxy'), agent, true), 'origin saw /agent-tls-proxy');
  assert.deepEqual(connectSeen.slice(tunnels), [[`origin.test:${tlsPort}`, 'Basic dXNlcjpwYXNz']]);
  agent.destroy();
});

test('http.Agent: a direct step in the middle of a route keeps the request options', async () => {
  const agent = systemProxyAgent({
    routes: new FixedRoutes({ kind: 'steps', steps: ['http://127.0.0.1:1', 'direct', proxyUrl] }),
  });
  const before = proxySeen.length;
  const lookup = (host, options, callback) =>
    options?.all ? callback(null, [{ address: '127.0.0.1', family: 4 }]) : callback(null, '127.0.0.1', 4);
  const body = await new Promise((resolve, reject) =>
    http
      .get(url('/agent-lookup'), { agent, lookup }, (res) => {
        let text = '';
        res.on('data', (chunk) => (text += chunk));
        res.on('end', () => resolve(text));
      })
      .on('error', reject),
  );
  assert.equal(body, 'origin saw /agent-lookup');
  assert.equal(proxySeen.length, before);
  agent.destroy();
});

test('http.Agent: keepAlive reuses the connection to a proxy before the last step', async () => {
  const agent = systemProxyAgent({
    keepAlive: true,
    routes: new FixedRoutes({ kind: 'steps', steps: [proxyUrl, 'direct'] }),
  });
  const before = proxyConnections;
  const seen = proxySeen.length;
  for (const path of ['/keep-1', '/keep-2', '/keep-3']) {
    assert.equal(await httpText(url(path), agent), `origin saw ${path}`);
  }
  assert.equal(proxyConnections - before, 1);
  assert.deepEqual(proxySeen.slice(seen), [
    [url('/keep-1'), 'Basic dXNlcjpwYXNz'],
    [url('/keep-2'), 'Basic dXNlcjpwYXNz'],
    [url('/keep-3'), 'Basic dXNlcjpwYXNz'],
  ]);
  assert.deepEqual(proxyConnectionHeaders.slice(seen), ['Keep-Alive', 'Keep-Alive', 'Keep-Alive']);
  agent.destroy();
});

test('http.Agent: keepAlive: false asks a forwarding proxy to close the connection', async () => {
  const agent = systemProxyAgent({
    keepAlive: false,
    routes: new FixedRoutes({ kind: 'steps', steps: [proxyUrl, 'direct'] }),
  });
  const seen = proxyConnectionHeaders.length;
  assert.equal(await httpText(url('/proxy-close'), agent), 'origin saw /proxy-close');
  assert.deepEqual(proxyConnectionHeaders.slice(seen), ['close']);
  agent.destroy();
});

test('http.Agent: keepAlive reuses a CONNECT tunnel', async () => {
  const tunnels = connectSeen.length;
  const tunnelled = systemProxyAgent({
    keepAlive: true,
    routes: new FixedRoutes({ kind: 'steps', steps: [connectProxyUrl, 'direct'] }),
  });
  for (const path of ['/tunnel-1', '/tunnel-2']) {
    assert.equal(await httpText(tlsUrl(path), tunnelled, true), `origin saw ${path}`);
  }
  assert.equal(connectSeen.length - tunnels, 1);
  tunnelled.destroy();
});

test('http.Agent: direct connections are pooled unless keepAlive is turned off', async () => {
  for (const [keepAlive, connections] of [
    [true, 1],
    [undefined, 1],
    [false, 2],
  ]) {
    const before = originConnections;
    const agent = systemProxyAgent({ keepAlive, routes: new FixedRoutes({ kind: 'steps', steps: ['direct'] }) });
    for (const path of [`/pooled-${keepAlive}-1`, `/pooled-${keepAlive}-2`]) {
      assert.equal(await httpText(url(path, 'localhost'), agent), `origin saw ${path}`);
    }
    assert.equal(originConnections - before, connections, `keepAlive: ${keepAlive}`);
    agent.destroy();
  }
});

test('http.Agent: an idle CONNECT tunnel closes after 5 s', { timeout: 15_000 }, async () => {
  const agent = systemProxyAgent({
    routes: new FixedRoutes({ kind: 'steps', steps: [connectProxyUrl, 'direct'] }),
  });
  const { keepAliveTimeout } = tlsOrigin;
  tlsOrigin.keepAliveTimeout = 60_000;
  const closed = new Promise((resolve) => connectProxy.once('connection', (socket) => socket.once('close', resolve)));
  const started = Date.now();
  try {
    assert.equal(await httpText(tlsUrl('/idle'), agent, true), 'origin saw /idle');
    await closed;
    const waited = Date.now() - started;
    assert.ok(waited >= 4_500 && waited < 10_000, `closed after ${waited} ms`);
  } finally {
    tlsOrigin.keepAliveTimeout = keepAliveTimeout;
    agent.destroy();
  }
});

test('http.Agent: a change of settings opens new connections', async () => {
  const routes = new FixedRoutes({ kind: 'steps', steps: [proxyUrl] });
  const agent = systemProxyAgent({ keepAlive: true, routes });
  const before = proxyConnections;
  assert.equal(await httpText(url('/gen-1'), agent), 'origin saw /gen-1');
  routes.generation += 1;
  assert.equal(await httpText(url('/gen-2'), agent), 'origin saw /gen-2');
  assert.equal(proxyConnections - before, 2);
  agent.destroy();
});

test('http.Agent: a request the proxy received and dropped is not sent to the next step', async () => {
  const agent = systemProxyAgent({
    keepAlive: true,
    routes: new FixedRoutes({ kind: 'steps', steps: [resetProxyUrl, proxyUrl] }),
  });
  const before = proxySeen.length;
  await assert.rejects(
    new Promise((resolve, reject) => {
      const req = http.request(url('/agent-reset'), { agent, method: 'POST' }, resolve);
      req.on('error', reject);
      req.end('x');
    }),
    (error) => error.code === 'ECONNRESET' && error.message === 'socket hang up',
  );
  assert.equal(proxySeen.length, before);
  agent.destroy();
});

test('http.Agent: negotiate names the proxy the step dials, and keeps a 407 on that step', async () => {
  const negotiating = await listen(
    http.createServer().on('connect', (req, socket) => {
      socket.end('HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Negotiate\r\n\r\n');
    }),
  );
  const host = '127.0.0.1';
  const agent = systemProxyAgent({
    proxyAuth: negotiateAuth(),
    routes: new FixedRoutes({ kind: 'steps', steps: [`http://${host}:${negotiating.address().port}`, connectProxyUrl] }),
  });
  const tunnels = connectSeen.length;
  const spn = process.platform === 'win32' ? `HTTP/${host}` : `HTTP@${host}`;
  try {
    await assert.rejects(httpText(tlsUrl('/negotiate'), agent, true), (error) =>
      error.message.includes(`Negotiate as ${spn}`),
    );
    assert.equal(connectSeen.length, tunnels);
  } finally {
    agent.destroy();
    negotiating.close();
  }
});

test('fetch: negotiate names the proxy the step dials, and keeps a 407 on that step', async () => {
  const negotiating = await listen(
    http.createServer().on('connect', (req, socket) => {
      socket.end('HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Negotiate\r\nContent-Length: 0\r\n\r\n');
    }),
  );
  const host = '127.0.0.1';
  const dispatcher = new SystemProxyDispatcher({
    proxyAuth: negotiateAuth(),
    routes: new FixedRoutes({ kind: 'steps', steps: [`http://${host}:${negotiating.address().port}`, connectProxyUrl] }),
  });
  const tunnels = connectSeen.length;
  const spn = process.platform === 'win32' ? `HTTP/${host}` : `HTTP@${host}`;
  try {
    await assert.rejects(request(tlsUrl('/negotiate'), { dispatcher }), (error) =>
      error.message.includes(`Negotiate as ${spn}`),
    );
    assert.equal(connectSeen.length, tunnels);
  } finally {
    await dispatcher.destroy();
    negotiating.close();
  }
});

test('http.Agent: maxSockets and maxTotalSockets are refused rather than left to hold requests back', () => {
  const routes = () => new FixedRoutes({ kind: 'steps', steps: ['direct'] });
  for (const name of ['maxSockets', 'maxTotalSockets']) {
    for (const value of [2, 0, Number.NaN]) {
      assert.throws(
        () => systemProxyAgent({ [name]: value, routes: routes() }),
        (error) => error.code === 'ERR_INVALID_ARG_VALUE' && error.message.startsWith(name),
        `${name}: ${value}`,
      );
    }
    systemProxyAgent({ [name]: Infinity, routes: routes() }).destroy();
  }
});

test('http.Agent: proxyEnv is refused rather than handed to Node agents that would proxy direct steps', () => {
  const routes = () => new FixedRoutes({ kind: 'steps', steps: ['direct'] });
  assert.throws(
    () => systemProxyAgent({ proxyEnv: { HTTP_PROXY: 'http://127.0.0.1:9' }, routes: routes() }),
    (error) => error.code === 'ERR_INVALID_ARG_VALUE' && error.message.startsWith('proxyEnv'),
  );
  systemProxyAgent({ proxyEnv: undefined, routes: routes() }).destroy();
});

test('http.Agent: a proxyTls path or socket is refused, as tls.connect would connect there instead of to the proxy', () => {
  const routes = () => new FixedRoutes({ kind: 'steps', steps: ['https://127.0.0.1:9', 'direct'] });
  for (const name of ['path', 'socket']) {
    assert.throws(
      () => systemProxyAgent({ proxyTls: { [name]: name === 'path' ? '\\\\.\\pipe\\elsewhere' : new net.Socket() }, routes: routes() }),
      (error) => error.code === 'ERR_INVALID_ARG_VALUE' && error.message.startsWith(`proxyTls.${name}`),
      name,
    );
  }
  systemProxyAgent({ proxyTls: { path: undefined, rejectUnauthorized: false }, routes: routes() }).destroy();
});

test('http.Agent: the agent\'s own path does not take an https: proxy\'s connection', async () => {
  const pipe = process.platform === 'win32' ? `\\\\.\\pipe\\agent-path-${process.pid}` : path.join(os.tmpdir(), `agent-path-${process.pid}.sock`);
  let piped = 0;
  const elsewhere = await new Promise((resolve) => {
    const server = net.createServer((socket) => {
      piped += 1;
      socket.destroy();
    });
    server.listen(pipe, () => resolve(server));
  });
  const proxy = net.createServer((socket) => socket.destroy());
  await new Promise((resolve) => proxy.listen(0, '127.0.0.1', resolve));
  let proxied = 0;
  proxy.on('connection', () => (proxied += 1));
  const agent = systemProxyAgent({ path: pipe, routes: new FixedRoutes({ kind: 'steps', steps: [`https://127.0.0.1:${proxy.address().port}`] }) });
  try {
    await new Promise((resolve) => http.get('http://example.test/', { agent }).on('error', resolve));
    assert.deepEqual([proxied, piped], [1, 0]);
  } finally {
    agent.destroy();
    proxy.close();
    elsewhere.close();
  }
});

test("http.Agent: an option of SystemProxyDispatcher or SystemProxyFetch is refused, not ignored", (t) => {
  let started = 0;
  t.mock.method(native, 'watchSync', () => {
    started += 1;
    return { current: () => ({ diagnostics: () => ({ rejected: [] }) }), close() {} };
  });
  for (const [name, value] of Object.entries({ answerForwarded407: true, requestTls: {}, allowH2: true, connections: 1, tls: {} })) {
    assert.throws(
      () => systemProxyAgent({ [name]: value, env: {}, precedence: 'ignore' }),
      (error) => error.code === 'ERR_INVALID_ARG_VALUE' && error.message.includes(` ${name} `),
      name,
    );
  }
  assert.equal(started, 0);
  systemProxyAgent({ keepAlive: false, connectTimeout: 500, proxyTls: {}, timeout: 1000, routes: new FixedRoutes({ kind: 'steps', steps: ['direct'] }) }).destroy();
});

test('http.Agent: an option Node refuses closes the watcher the call started', (t) => {
  let closed = 0;
  const snapshot = { diagnostics: () => ({ rejected: [] }) };
  t.mock.method(native, 'watchSync', () => ({ current: () => snapshot, close: () => (closed += 1) }));
  assert.throws(() => systemProxyAgent({ scheduling: 'bogus' }), (error) => error.code === 'ERR_INVALID_ARG_VALUE');
  assert.equal(closed, 1);
  const routes = new FixedRoutes({ kind: 'steps', steps: ['direct'] });
  let ownerCloses = 0;
  routes.close = () => (ownerCloses += 1);
  assert.throws(() => systemProxyAgent({ scheduling: 'bogus', routes }), (error) => error.code === 'ERR_INVALID_ARG_VALUE');
  assert.equal(ownerCloses, 0);
});

test('each way a client ends closes the watcher it started, and only that one', async (t) => {
  let closed = 0;
  const snapshot = { diagnostics: () => ({ rejected: [] }) };
  t.mock.method(native, 'watchSync', () => ({ current: () => snapshot, close: () => (closed += 1) }));
  const routes = new FixedRoutes({ kind: 'steps', steps: ['direct'] });
  let ownerCloses = 0;
  routes.close = () => (ownerCloses += 1);
  for (const [what, end] of [
    ['http.Agent destroy()', (options) => systemProxyAgent(options).destroy()],
    ['dispatcher close()', (options) => new SystemProxyDispatcher(options).close()],
    ['dispatcher destroy()', (options) => new SystemProxyDispatcher(options).destroy()],
  ]) {
    const before = closed;
    await end({});
    assert.equal(closed - before, 1, what);
    await end({ routes });
    assert.equal(closed - before, 1, what);
  }
  assert.equal(ownerCloses, 0);
});

test('a connectTimeout setTimeout cannot take is refused by both clients', () => {
  const routes = () => new FixedRoutes({ kind: 'steps', steps: ['direct'] });
  for (const connectTimeout of [Infinity, Number.NaN, 0, -1, 2 ** 31, '500']) {
    const refused = (error) => error.code === 'ERR_INVALID_ARG_VALUE' && /connectTimeout/.test(error.message);
    assert.throws(() => systemProxyAgent({ connectTimeout, routes: routes() }), refused, String(connectTimeout));
    assert.throws(() => new SystemProxyDispatcher({ connectTimeout, routes: routes() }), refused, String(connectTimeout));
  }
  systemProxyAgent({ connectTimeout: 2 ** 31 - 1, routes: routes() }).destroy();
  systemProxyAgent({ connectTimeout: null, routes: routes() }).destroy();
  new SystemProxyDispatcher({ connectTimeout: null, routes: routes() }).destroy();
});

test('both clients refuse a Routes option beside routes', async (t) => {
  let started = 0;
  t.mock.method(native, 'watchSync', () => (started += 1, { current: () => ({}), close: () => {} }));
  const routes = new FixedRoutes({ kind: 'steps', steps: ['direct'] });
  for (const [name, value] of [['pac', 'none'], ['watch', false], ['env', {}], ['precedence', 'ignore']]) {
    const refused = (error) => error.code === 'ERR_INVALID_ARG_VALUE' && error.message.startsWith(name);
    assert.throws(() => systemProxyAgent({ routes, [name]: value }), refused, name);
    assert.throws(() => new SystemProxyDispatcher({ routes, [name]: value }), refused, name);
  }
  systemProxyAgent({ routes, pac: undefined }).destroy();
  await new SystemProxyDispatcher({ routes, pac: undefined }).destroy();
  assert.equal(started, 0);
});

test('SystemProxyDispatcher refuses an option it does not list', () => {
  const routes = () => new FixedRoutes({ kind: 'steps', steps: ['direct'] });
  const refused = {
    connect: /requestTls/,
    tls: /requestTls/,
    ca: /requestTls/,
    servername: /requestTls/,
    session: /one destination/,
    ALPNProtocols: /allowH2/,
    headers: /each request/,
    token: /proxyAuth/,
    username: /proxyAuth/,
    socketPath: /socketPath option$/,
    factory: /factory option$/,
    proxyTunnel: /proxyTunnel option$/,
    keepAlive: /keepAlive option$/,
    constructor: /constructor option$/,
    toString: /toString option$/,
  };
  for (const [name, hint] of Object.entries(refused)) {
    assert.throws(
      () => new SystemProxyDispatcher({ routes: routes(), [name]: {} }),
      (error) => error.code === 'ERR_INVALID_ARG_VALUE' && error.message.includes(name) && hint.test(error.message),
      name,
    );
  }
  const tlsRefused = {
    proxyTls: { timeout: /connectTimeout/, path: /proxy/, socketPath: /proxy/, socket: /proxy/ },
    requestTls: {
      timeout: /connectTimeout/,
      path: /proxy/,
      socketPath: /proxy/,
      socket: /proxy/,
      session: /one destination/,
      ALPNProtocols: /HTTP\/1\.1/,
    },
  };
  for (const [option, names] of Object.entries(tlsRefused)) {
    for (const [name, hint] of Object.entries(names)) {
      for (const value of [0, 'x']) {
        assert.throws(
          () => new SystemProxyDispatcher({ routes: routes(), [option]: { [name]: value } }),
          (error) =>
            error.code === 'ERR_INVALID_ARG_VALUE' && error.message.includes(`${option}.${name}`) && hint.test(error.message),
          `${option}.${name}`,
        );
      }
    }
  }
  const listed = {
    proxyAuth: undefined,
    proxyTls: { servername: 'proxy.test', rejectUnauthorized: true, timeout: undefined },
    requestTls: { servername: 'origin.test', minVersion: 'TLSv1.2', session: undefined },
    connectTimeout: 1_000,
    connections: 4,
    pipelining: 1,
    headersTimeout: 1_000,
    bodyTimeout: 1_000,
    keepAliveTimeout: 1_000,
    keepAliveMaxTimeout: 2_000,
    allowH2: false,
    connect: undefined,
  };
  new SystemProxyDispatcher({ routes: routes(), ...listed }).destroy();
});

test('fetch: a composed dispatcher closes and destroys', async () => {
  const routes = () => new FixedRoutes({ kind: 'steps', steps: ['direct'] });
  const passThrough = (dispatch) => (opts, handler) => dispatch(opts, handler);
  const closing = new SystemProxyDispatcher({ routes: routes() }).compose(passThrough);
  const response = await fetch(url('/composed', '127.0.0.1'), { dispatcher: closing });
  assert.equal(await response.text(), 'origin saw /composed');
  const destroying = new SystemProxyDispatcher({ routes: routes() }).compose(passThrough);
  await closing.close();
  await destroying.destroy();
  for (const dispatcher of [closing, destroying]) {
    await assert.rejects(fetch(url('/composed', '127.0.0.1'), { dispatcher }), (error) => {
      assert.equal(error.cause?.code, 'ERR_PROXY_CLOSED');
      return true;
    });
  }
});

test('fetch: requestTls leaves a direct step to judge the certificate', async () => {
  const dispatcher = new SystemProxyDispatcher({
    routes: new FixedRoutes({ kind: 'steps', steps: ['direct'] }),
    requestTls: { rejectUnauthorized: false },
  });
  await assert.rejects(fetch(`https://127.0.0.1:${tlsPort}/direct-tls`, { dispatcher }), (error) =>
    /certificate|self.signed/i.test(`${error.cause?.code} ${error.cause?.message}`),
  );
  await dispatcher.close();
});

test("http.Agent: the agent's timeout holds on a reused keep-alive socket", { timeout: 10_000 }, async () => {
  let requests = 0;
  let connections = 0;
  const server = await listen(http.createServer((req, res) => ++requests === 1 && res.end('first')));
  server.on('connection', () => (connections += 1));
  const agent = systemProxyAgent({ timeout: 300, routes: new FixedRoutes({ kind: 'steps', steps: ['direct'] }) });
  const get = () =>
    new Promise((resolve) => {
      const req = http.get({ agent, host: '127.0.0.1', port: server.address().port, path: '/' }, (res) => {
        res.resume();
        res.on('end', () => resolve('answered'));
      });
      req.on('timeout', () => {
        req.destroy();
        resolve('timeout');
      });
      req.on('error', () => {});
    });
  try {
    assert.equal(await get(), 'answered');
    const started = Date.now();
    assert.equal(await get(), 'timeout');
    assert.ok(Date.now() - started < 2_000, `timed out after ${Date.now() - started} ms`);
    assert.equal(connections, 1);
  } finally {
    agent.destroy();
    server.closeAllConnections();
    server.close();
  }
});

for (const [timeout, expected] of [
  [undefined, 0],
  [300, 300],
  [8_000, 8_000],
]) {
  test(`http.Agent: a reused socket carries the agent's timeout (${timeout ?? 'none'})`, async () => {
    const server = await listen(http.createServer((req, res) => res.end('ok')));
    const agent = systemProxyAgent({ timeout, routes: new FixedRoutes({ kind: 'steps', steps: ['direct'] }) });
    const get = () =>
      new Promise((resolve, reject) =>
        http
          .get({ agent, host: '127.0.0.1', port: server.address().port, path: '/' }, (res) => {
            const socket = res.socket;
            const carried = socket.timeout ?? 0;
            res.resume();
            res.on('end', () => resolve({ socket, carried }));
          })
          .on('error', reject),
      );
    try {
      const first = await get();
      const second = await get();
      assert.equal(second.socket, first.socket);
      assert.equal(second.carried, expected);
    } finally {
      agent.destroy();
      server.closeAllConnections();
      server.close();
    }
  });
}

test('undici: a request the proxy received and dropped is not sent to the next step', async () => {
  const dispatcher = new SystemProxyDispatcher({
    routes: new FixedRoutes({ kind: 'steps', steps: [resetProxyUrl, proxyUrl] }),
  });
  const before = proxySeen.length;
  await assert.rejects(request(url('/post-reset'), { dispatcher, method: 'POST', body: 'x' }), { code: 'UND_ERR_SOCKET' });
  assert.equal(proxySeen.length, before);
  await dispatcher.close();
});

test('undici: with answerForwarded407, a request the proxy received and dropped is not sent to the next step', async () => {
  const dispatcher = new SystemProxyDispatcher({
    routes: new FixedRoutes({ kind: 'steps', steps: [resetProxyUrl, proxyUrl] }),
    proxyAuth: { start: () => ({ respond: async () => undefined }) },
    answerForwarded407: true,
  });
  const before = proxySeen.length;
  await assert.rejects(request(url('/post-reset-answered'), { dispatcher, method: 'POST', body: 'x' }), { code: 'UND_ERR_SOCKET' });
  assert.equal(proxySeen.length, before);
  await dispatcher.close();
});

function upgrade(target, agent, value = 'websocket', array = false) {
  const headers = array
    ? ['Connection', 'Upgrade', ...[value].flat().flatMap((one) => ['Upgrade', one])]
    : { Connection: 'Upgrade', Upgrade: value };
  return new Promise((resolve, reject) => {
    http
      .get(target, { agent, headers })
      .on('upgrade', (res, socket) => {
        socket.destroy();
        resolve(res.statusCode);
      })
      .on('response', (res) => resolve(res.statusCode))
      .on('error', reject);
  });
}

function httpText(target, agent, secure = false) {
  return new Promise((resolve, reject) => {
    (secure ? https : http)
      .get(target, { agent, rejectUnauthorized: false }, (res) => {
        let text = '';
        res.on('data', (chunk) => (text += chunk));
        res.on('end', () => resolve(text));
      })
      .on('error', reject);
  });
}

test('both clients refuse a proxyAuth with no start method', () => {
  const routes = new Routes({ env: {}, watch: false });
  try {
    for (const proxyAuth of [{}, () => {}, 'basic']) {
      assert.throws(() => new SystemProxyDispatcher({ routes, proxyAuth }), { code: 'ERR_INVALID_ARG_VALUE' });
      assert.throws(() => systemProxyAgent({ routes, proxyAuth }), { code: 'ERR_INVALID_ARG_VALUE' });
    }
  } finally {
    routes.close();
  }
});

test('a client reads each option once', () => {
  const routes = new Routes({ env: {}, watch: false });
  const reads = [];
  const options = { routes };
  for (const name of ['bypass', 'connectTimeout']) {
    Object.defineProperty(options, name, { enumerable: true, get: () => void reads.push(name) });
  }
  try {
    new SystemProxyDispatcher(options).destroy();
    systemProxyAgent(options).destroy();
  } finally {
    routes.close();
  }
  assert.deepEqual(reads, ['bypass', 'connectTimeout', 'bypass', 'connectTimeout']);
});
