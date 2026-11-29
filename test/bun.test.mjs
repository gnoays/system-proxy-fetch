
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import tls from 'node:tls';
import { spawn } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import native from 'proxy-watch';
import { Routes, RouteError, usableSteps } from '../dist/core.mjs';
import { ProxyTunnelError, SystemProxyFetch, basicAuth, negotiateAuth } from '../dist/bun.mjs';
import { selfSigned } from './certs.mjs';

const onBun = typeof Bun !== 'undefined';
const bunTest = (name, fn) => test(name, { skip: !onBun && 'needs Bun' }, fn);

const listen = (server) =>
  new Promise((resolve) => server.listen(0, '127.0.0.1', () => resolve(server)));

const servers = [];
const sockets = new Set();
const originSeen = [];
let plainPort;
let tlsPort;

before(async () => {
  const answer = (req, res) => {
    let body = '';
    req.on('data', (chunk) => (body += chunk));
    req.on('end', () => {
      originSeen.push([req.method, req.url, body]);
      res.end(`origin saw ${req.url}`);
    });
  };
  const { key, cert } = selfSigned('origin.test');
  const plain = await listen(http.createServer(answer));
  const secure = await listen(https.createServer({ key, cert }, answer));
  servers.push(plain, secure);
  plainPort = plain.address().port;
  tlsPort = secure.address().port;
});

after(() => {
  for (const socket of sockets) socket.destroy();
  for (const server of servers) {
    server.closeAllConnections?.();
    server.close();
  }
});

async function proxy({ refuse, secure = false, require, requireForwarded, challenge = 'Basic realm="r"' } = {}) {
  const seen = [];
  const state = { seen, connections: 0, closed: 0 };
  const accept = (client) => {
    const connection = ++state.connections;
    sockets.add(client);
    client.on('close', () => {
      sockets.delete(client);
      state.closed += 1;
    });
    client.on('error', () => {});
    let buffer = '';
    const onData = (chunk) => {
      buffer += chunk.toString('latin1');
      const end = buffer.indexOf('\r\n\r\n');
      if (end === -1) return;
      const [line, ...lines] = buffer.slice(0, end).split('\r\n');
      const rest = buffer.slice(end + 4);
      buffer = '';
      const [method, target] = line.split(' ');
      const authorization = lines
        .find((header) => /^proxy-authorization:/i.test(header))
        ?.replace(/^[^:]*:\s*/, '');
      seen.push([connection, method, target, authorization]);
      if (method === 'CONNECT') {
        client.off('data', onData);
        if (require !== undefined && authorization !== require) {
          client.end(`HTTP/1.1 407 No\r\nProxy-Authenticate: ${challenge}\r\nContent-Length: 0\r\n\r\n`);
          return;
        }
        if (refuse) {
          client.end(`HTTP/1.1 ${refuse} No\r\nContent-Length: 0\r\n\r\n`);
          return;
        }
        const upstream = net.connect(Number(target.split(':').pop()), '127.0.0.1', () => {
          client.write('HTTP/1.1 200 Connection Established\r\n\r\n');
          if (rest) upstream.write(rest, 'latin1');
          client.pipe(upstream);
          upstream.pipe(client);
        });
        upstream.on('error', () => client.destroy());
        return;
      }
      client.off('data', onData);
      const length = Number(lines.find((h) => /^content-length:/i.test(h))?.replace(/^[^:]*:\s*/, '') ?? 0);
      const body = Buffer.from(rest, 'latin1');
      const send = (payload) => {
        if (requireForwarded !== undefined && authorization !== requireForwarded) {
          client.write(`HTTP/1.1 407 No\r\nProxy-Authenticate: ${challenge}\r\nContent-Length: 0\r\n\r\n`);
          if (!lines.some((h) => /^transfer-encoding:\s*chunked/i.test(h))) client.on('data', onData);
          else {
            let tail = rest;
            const skip = (chunk) => {
              tail += chunk.toString('latin1');
              if (!tail.includes('0\r\n\r\n')) return;
              client.off('data', skip);
              client.on('data', onData);
            };
            if (tail.includes('0\r\n\r\n')) client.on('data', onData);
            else client.on('data', skip);
          }
          return;
        }
        const forwarded = http.request(
          target.replace('origin.test', '127.0.0.1'),
          { method, headers: { 'content-length': payload.length } },
          (res) => {
            let text = '';
            res.on('data', (chunk) => (text += chunk));
            res.on('end', () => {
              const location = res.headers.location ? `Location: ${res.headers.location}\r\n` : '';
              client.write(`HTTP/1.1 ${res.statusCode} OK\r\n${location}Content-Length: ${Buffer.byteLength(text)}\r\n\r\n${text}`);
              client.on('data', onData);
            });
          },
        );
        forwarded.on('error', () => client.destroy());
        forwarded.end(payload);
      };
      if (body.length >= length) send(body.subarray(0, length));
      else {
        let gathered = body;
        const more = (chunk) => {
          gathered = Buffer.concat([gathered, chunk]);
          if (gathered.length < length) return;
          client.off('data', more);
          send(gathered.subarray(0, length));
        };
        client.on('data', more);
      }
    };
    client.on('data', onData);
  };
  const server = secure ? tls.createServer(selfSigned('proxy.test'), accept) : net.createServer(accept);
  await listen(server);
  servers.push(server);
  return { ...state, state, url: `${secure ? 'https' : 'http'}://127.0.0.1:${server.address().port}` };
}

async function deadUrl() {
  const server = await listen(net.createServer());
  const port = server.address().port;
  await new Promise((resolve) => server.close(resolve));
  return `http://127.0.0.1:${port}`;
}

class FixedRoutes extends Routes {
  constructor(steps) {
    super({ env: {}, precedence: 'ignore', watch: false });
    this.fixed = steps;
    this.bumps = 0;
  }
  async resolve(url, speaks) {
    return { steps: usableSteps({ kind: 'steps', steps: this.fixed }, speaks), generation: this.bumps };
  }
}

const plainUrl = (path) => `http://origin.test:${plainPort}${path}`;
const tlsUrl = (path) => `https://origin.test:${tlsPort}${path}`;

function withFetch(routes, fn, options = {}) {
  const client = new SystemProxyFetch({ routes, tls: { rejectUnauthorized: false }, ...options });
  return Promise.resolve(fn(client.fetch, client)).finally(() => client.close());
}

test('SystemProxyFetch refuses to construct outside Bun', { skip: onBun && 'on Bun' }, () => {
  assert.throws(() => new SystemProxyFetch({ routes: new FixedRoutes(['direct']) }), TypeError);
});

bunTest('direct connects without the *_PROXY of the environment', async () => {
  const child = `
import { SystemProxyFetch } from ${JSON.stringify(new URL('../dist/bun.mjs', import.meta.url).href)};
const url = ${JSON.stringify(`http://127.0.0.1:${plainPort}/direct`)};
const plain = await fetch(url).then(() => 'reached', (error) => error.code);
const client = new SystemProxyFetch({ env: {}, precedence: 'only' });
console.log(plain, await (await client.fetch(url)).text());
client.close();
`;
  const dead = await deadUrl();
  const others = Object.entries(process.env).filter(([name]) => !/_proxy$/i.test(name));
  const result = await new Promise((resolve, reject) => {
    const spawned = spawn(process.execPath, ['-e', child], {
      env: { ...Object.fromEntries(others), HTTP_PROXY: dead },
      timeout: 15_000,
    });
    let stdout = '';
    let stderr = '';
    spawned.stdout.on('data', (chunk) => (stdout += chunk));
    spawned.stderr.on('data', (chunk) => (stderr += chunk));
    spawned.on('error', reject);
    spawned.on('close', () => resolve({ stdout, stderr }));
  });
  assert.match(result.stdout.trim(), /^ECONNREFUSED origin saw \/direct$/, result.stderr);
});

bunTest('init headers given as a one-shot iterable reach every hop', async () => {
  const origin = await redirector();
  await withFetch(new HostRoutes(await deadUrl()), async (fetch) => {
    function* pairs() {
      yield ['authorization', 'secret'];
    }
    const response = await fetch(`http://localhost:${origin.port}/same`, { headers: pairs() });
    assert.equal(await response.text(), 'landed GET ');
  });
  assert.deepEqual(origin.seen.map(([, , path, , authorization]) => [path, authorization]), [
    ['/same', 'secret'],
    ['/land', 'secret'],
  ]);
});

bunTest('a null init is no options, and an init body leaves a read Request unread again', async () => {
  const p = await proxy();
  await withFetch(new FixedRoutes([await deadUrl(), p.url]), async (fetch) => {
    assert.equal(await (await fetch(plainUrl('/null'), null)).text(), 'origin saw /null');
    const read = new Request(plainUrl('/read'), { method: 'POST', body: 'first' });
    await read.text();
    const response = await fetch(read, { body: 'second' });
    assert.equal(await response.text(), 'origin saw /read');
  });
  assert.deepEqual(originSeen.at(-1), ['POST', '/read', 'second']);
});

bunTest('a data: URL goes to Bun\'s fetch whatever the route', async () => {
  await withFetch(new FixedRoutes(['socks5://127.0.0.1:1']), async (fetch) => {
    assert.equal(await (await fetch('data:text/plain,hi')).text(), 'hi');
  });
});

bunTest('a proxy step takes http: forwarded and https: through CONNECT, NO_PROXY or not', async () => {
  const p = await proxy();
  const before = process.env.NO_PROXY;
  process.env.NO_PROXY = 'origin.test';
  try {
    await withFetch(new FixedRoutes([p.url]), async (fetch) => {
      assert.equal(await (await fetch(plainUrl('/f'))).text(), 'origin saw /f');
      assert.equal(await (await fetch(tlsUrl('/t'))).text(), 'origin saw /t');
    });
  } finally {
    if (before === undefined) delete process.env.NO_PROXY;
    else process.env.NO_PROXY = before;
  }
  assert.deepEqual(
    p.seen.map(([, method, target]) => [method, target]),
    [
      ['GET', plainUrl('/f')],
      ['CONNECT', `origin.test:${tlsPort}`],
    ],
  );
});

bunTest('a refused CONNECT whose headers are named as Object methods is still a ProxyTunnelError', async () => {
  const server = await listen(
    net.createServer((socket) => {
      socket.on('error', () => {});
      socket.once('data', () => socket.end('HTTP/1.1 403 No\r\nConstructor: x\r\nToString: y\r\nContent-Length: 0\r\n\r\n'));
    }),
  );
  servers.push(server);
  await withFetch(new FixedRoutes([`http://127.0.0.1:${server.address().port}`]), async (fetch) => {
    await assert.rejects(fetch(tlsUrl('/odd')), (error) => {
      assert.ok(error instanceof ProxyTunnelError, String(error));
      assert.equal(error.statusCode, 403);
      assert.deepEqual(error.headers.constructor, ['x']);
      return true;
    });
  });
});

for (const [what, dead] of [
  ['refuses the connection', deadUrl],
  ['has a name that does not resolve', async () => 'http://proxy.invalid:9'],
]) {
  bunTest(`a proxy that ${what} hands the request to the next step`, async () => {
    const p = await proxy();
    await withFetch(new FixedRoutes([await dead(), p.url]), async (fetch) => {
      assert.equal(await (await fetch(plainUrl('/next'))).text(), 'origin saw /next');
    });
    assert.equal(p.seen.length, 1);
  });
}

bunTest('a refused CONNECT fails with ProxyTunnelError and goes no further', async () => {
  const refusing = await proxy({ refuse: 403 });
  const next = await proxy();
  await withFetch(new FixedRoutes([refusing.url, next.url]), async (fetch) => {
    await assert.rejects(fetch(tlsUrl('/x')), (error) => {
      assert.ok(error instanceof ProxyTunnelError);
      assert.equal(error.code, 'ERR_PROXY_TUNNEL');
      assert.equal(error.statusCode, 403);
      return true;
    });
  });
  assert.equal(next.seen.length, 0);
});

const oneShotBodies = {
  'a stream': () => new ReadableStream({
    start(controller) {
      controller.enqueue(new TextEncoder().encode('streamed'));
      controller.close();
    },
  }),
  'an async iterable': () => (async function* () {
    yield new TextEncoder().encode('streamed');
  })(),
};
for (const [kind, make] of Object.entries(oneShotBodies)) {
  bunTest(`${kind} body goes to the first step alone`, async () => {
    const p = await proxy();
    await withFetch(new FixedRoutes([await deadUrl(), p.url]), async (fetch) => {
      await assert.rejects(fetch(plainUrl('/s'), { method: 'POST', body: make(), duplex: 'half' }), (error) => {
        assert.equal(error.code, 'ECONNREFUSED');
        return true;
      });
    });
    assert.equal(p.seen.length, 0);
  });
}

bunTest('a Request with a body reaches the next step whole', async () => {
  const p = await proxy();
  originSeen.length = 0;
  await withFetch(new FixedRoutes([await deadUrl(), p.url]), async (fetch) => {
    const response = await fetch(new Request(plainUrl('/r'), { method: 'POST', body: 'payload' }));
    assert.equal(await response.text(), 'origin saw /r');
  });
  assert.deepEqual(originSeen, [['POST', '/r', 'payload']]);
});

bunTest('a proxy or session in init is ignored', async () => {
  const session = { fetch: () => Promise.reject(new Error('the init session was used')) };
  await withFetch(new FixedRoutes(['direct']), async (fetch) => {
    const response = await fetch(`http://127.0.0.1:${plainPort}/i`, { proxy: await deadUrl(), session });
    assert.equal(await response.text(), 'origin saw /i');
  });
});

bunTest('a reset from a proxy is not handed to the next step', async () => {
  const reset = await listen(net.createServer((socket) => socket.once('data', () => socket.resetAndDestroy())));
  servers.push(reset);
  const p = await proxy();
  await withFetch(new FixedRoutes([`http://127.0.0.1:${reset.address().port}`, p.url]), async (fetch) => {
    await assert.rejects(fetch(plainUrl('/reset')), { code: 'ECONNRESET' });
  });
  assert.equal(p.seen.length, 0);
});

bunTest('a 407 to a forwarded http: request is the response, and goes no further', async () => {
  const refusing = await listen(http.createServer((req, res) => res.writeHead(407, { 'proxy-authenticate': 'Basic' }).end()));
  servers.push(refusing);
  const p = await proxy();
  await withFetch(new FixedRoutes([`http://127.0.0.1:${refusing.address().port}`, p.url]), async (fetch) => {
    const response = await fetch(plainUrl('/auth'));
    assert.equal(response.status, 407);
    assert.equal(response.headers.get('proxy-authenticate'), 'Basic');
  });
  assert.equal(p.seen.length, 0);
});

bunTest('a data: URL works with the global fetch replaced by this one', async () => {
  const global = globalThis.fetch;
  await withFetch(new FixedRoutes(['direct']), async (fetch) => {
    globalThis.fetch = fetch;
    try {
      assert.equal(await (await fetch('data:text/plain,hi')).text(), 'hi');
    } finally {
      globalThis.fetch = global;
    }
  });
});

bunTest('close() and Symbol.dispose refuse later requests and leave a routes passed in open', async () => {
  const routes = new FixedRoutes(['direct']);
  let closes = 0;
  routes.close = () => (closes += 1);
  for (const end of [(client) => client.close(), (client) => client[Symbol.dispose]()]) {
    const client = new SystemProxyFetch({ routes });
    end(client);
    await assert.rejects(client.fetch(`http://127.0.0.1:${plainPort}/`), { code: 'ERR_PROXY_CLOSED' });
  }
  assert.equal(closes, 0);
});

bunTest('close() and Symbol.dispose close the watcher the client started', () => {
  const { watchSync } = native;
  let closed = 0;
  native.watchSync = () => ({ current: () => ({ diagnostics: () => ({ rejected: [] }) }), close: () => (closed += 1) });
  try {
    for (const end of [(client) => client.close(), (client) => client[Symbol.dispose]()]) {
      const before = closed;
      end(new SystemProxyFetch({}));
      assert.equal(closed - before, 1);
    }
  } finally {
    native.watchSync = watchSync;
  }
});

bunTest('close() lets a request fetching its PAC script finish, and then closes the watcher', async () => {
  let release;
  let asked = 0;
  const pac = await listen(
    http.createServer((_req, res) => {
      asked += 1;
      release = () => res.end('unused');
    }),
  );
  servers.push(pac);
  const pacUrl = `http://127.0.0.1:${pac.address().port}/a.pac`;
  const snapshot = {
    route: () => ({ kind: 'pac', engine: 'none', pacUrl }),
    routeAsync: async (_url, options) =>
      options.script === undefined ? { kind: 'pac', engine: 'none', pacUrl } : { kind: 'steps', engine: 'quickjs', steps: ['direct'] },
    diagnostics: () => ({ rejected: [] }),
  };
  const { watchSync } = native;
  let closed = 0;
  native.watchSync = () => ({ current: () => snapshot, close: () => (closed += 1) });
  try {
    const client = new SystemProxyFetch({ env: {}, precedence: 'ignore' });
    const response = client.fetch(`http://127.0.0.1:${plainPort}/pac`);
    while (asked === 0) await new Promise((resolve) => setTimeout(resolve, 10));
    client.close();
    assert.equal(closed, 0);
    release();
    assert.equal(await (await response).text(), 'origin saw /pac');
    assert.equal(closed, 1);
  } finally {
    native.watchSync = watchSync;
  }
});

bunTest("an abort reaches a request whose route is still fetching its PAC script", async () => {
  let asked = 0;
  const pac = await listen(http.createServer(() => (asked += 1)));
  servers.push(pac);
  const pacUrl = `http://127.0.0.1:${pac.address().port}/a.pac`;
  const snapshot = {
    route: () => ({ kind: 'pac', engine: 'none', pacUrl }),
    routeAsync: async () => ({ kind: 'pac', engine: 'none', pacUrl }),
    diagnostics: () => ({ rejected: [] }),
  };
  const { watchSync } = native;
  native.watchSync = () => ({ current: () => snapshot, close() {} });
  try {
    const client = new SystemProxyFetch({ env: {}, precedence: 'ignore' });
    const controller = new AbortController();
    const reason = new Error('stop');
    const pending = client.fetch(`http://127.0.0.1:${plainPort}/pac-abort`, { signal: controller.signal }).then(() => 'answered', (e) => e);
    while (asked === 0) await new Promise((resolve) => setTimeout(resolve, 10));
    const started = Date.now();
    controller.abort(reason);
    assert.equal(await pending, reason);
    assert.ok(Date.now() - started < 1000, `took ${Date.now() - started} ms`);
    pac.closeAllConnections();
    await client.close();
  } finally {
    native.watchSync = watchSync;
  }
});

bunTest('SOCKS steps are left out, and a route left with direct alone is a RouteError', async () => {
  await withFetch(new FixedRoutes(['socks5://127.0.0.1:1', 'direct']), async (fetch) => {
    await assert.rejects(fetch(plainUrl('/k')), RouteError);
  });
  await withFetch(new FixedRoutes(['socks5://127.0.0.1:1']), async (fetch) => {
    await assert.rejects(fetch(plainUrl('/k')), RouteError);
  });
});

for (const [userinfo, expected] of [
  ['alice:pw@', 'Basic YWxpY2U6cHc='],
  ['alice:@', 'Basic YWxpY2U6'],
  ['alice@', undefined],
]) {
  bunTest(`a proxy URL with ${userinfo} sends ${expected ?? 'no Basic'}, forwarded and to CONNECT`, async () => {
    const p = await proxy();
    const url = p.url.replace('http://', `http://${userinfo}`);
    const routes = new Routes({ env: { http_proxy: url, https_proxy: url }, precedence: 'before-system', watch: false });
    try {
      await withFetch(routes, async (fetch) => {
        await (await fetch(plainUrl('/a'))).text();
        await (await fetch(tlsUrl('/a'))).text();
      });
    } finally {
      routes.close();
    }
    assert.deepEqual(
      p.seen.map(([, method, , authorization]) => [method, authorization]),
      [
        ['GET', expected],
        ['CONNECT', expected],
      ],
    );
  });
}

bunTest('a settings change opens a new session and closes the idle connections of the old', async () => {
  const p = await proxy();
  const routes = new FixedRoutes([p.url]);
  await withFetch(routes, async (fetch) => {
    await (await fetch(plainUrl('/g0'))).text();
    await (await fetch(plainUrl('/g0'))).text();
    assert.equal(p.state.connections, 1);
    routes.bumps += 1;
    await (await fetch(plainUrl('/g1'))).text();
    assert.equal(p.state.connections, 2);
    const deadline = Date.now() + 2000;
    while (p.state.closed < 1 && Date.now() < deadline) await new Promise((resolve) => setTimeout(resolve, 20));
    assert.equal(p.state.closed, 1);
  });
});

bunTest('a request of an older generation takes the sessions of the newer', async () => {
  const p = await proxy();
  const routes = new FixedRoutes([p.url]);
  await withFetch(routes, async (fetch) => {
    routes.bumps = 1;
    await (await fetch(plainUrl('/new'))).text();
    routes.bumps = 0;
    await (await fetch(plainUrl('/old'))).text();
  });
  assert.equal(p.state.connections, 1);
});

bunTest('a settings change closes a connection in use once its request has its response', async () => {
  const p = await proxy();
  const origin = await redirector();
  const routes = new FixedRoutes([p.url]);
  await withFetch(routes, async (fetch) => {
    const pending = fetch(`http://127.0.0.1:${origin.port}/slow`);
    await new Promise((resolve) => setTimeout(resolve, 100));
    routes.bumps += 1;
    await (await fetch(plainUrl('/g1'))).text();
    assert.equal(await (await pending).text(), 'slow');
    const deadline = Date.now() + 2000;
    while (p.state.closed < 1 && Date.now() < deadline) await new Promise((resolve) => setTimeout(resolve, 20));
    assert.equal(p.state.closed, 1);
  });
});

async function redirector() {
  const seen = [];
  const server = await listen(
    http.createServer((req, res) => {
      let body = '';
      req.on('data', (chunk) => (body += chunk));
      req.on('end', () => {
        const { port } = server.address();
        const { pathname } = new URL(req.url, 'http://base.invalid');
        seen.push([req.headers.host.split(':')[0], req.method, pathname, body, req.headers.authorization ?? null, req.headers['content-type'] ?? null, req.headers.cookie ?? null, ['content-encoding', 'content-language', 'content-location'].filter((name) => name in req.headers)]);
        const to = {
          '/to-proxy': [307, `http://127.0.0.1:${port}/to-direct`],
          '/to-direct': [308, `http://localhost:${port}/land#fragment`],
          '/see-other': [303, `http://localhost:${port}/land`],
          '/same': [302, '/land'],
          '/moved': [301, '/land'],
          '/found': [302, '/land'],
          '/loop': [302, '/loop'],
          '/to-ftp': [302, 'ftp://ftp.invalid/'],
        }[pathname];
        if (pathname === '/no-location') res.writeHead(302).end();
        else if (to) res.writeHead(to[0], { location: to[1] }).end();
        else if (pathname === '/slow-redirect') {
          setTimeout(() => res.writeHead(307, { location: `http://127.0.0.1:${port}/land` }).end(), 300);
        }
        else if (pathname === '/slow') setTimeout(() => res.end('slow'), 300);
        else res.end(`landed ${req.method} ${body}`);
      });
    }),
  );
  servers.push(server);
  return { seen, port: server.address().port };
}

class HostRoutes extends FixedRoutes {
  constructor(proxyUrl) {
    super([]);
    this.proxyUrl = proxyUrl;
  }
  async resolve(url, speaks) {
    const steps = new URL(url).hostname === 'localhost' ? ['direct'] : [this.proxyUrl];
    return { steps: usableSteps({ kind: 'steps', steps }, speaks), generation: 0 };
  }
}

bunTest('each URL a redirect leads to takes its own route', async () => {
  const p = await proxy();
  const origin = await redirector();
  await withFetch(new HostRoutes(p.url), async (fetch) => {
    const response = await fetch(`http://localhost:${origin.port}/to-proxy`, {
      method: 'POST',
      body: 'payload',
      headers: { authorization: 'secret', cookie: 'sid=1' },
    });
    const copy = response.clone();
    assert.equal(await response.text(), 'landed POST payload');
    assert.equal(response.redirected, true);
    assert.equal(response.url, `http://localhost:${origin.port}/land`);
    assert.equal(copy.redirected, true);
    assert.equal(copy.url, response.url);
    assert.equal(copy.clone().redirected, true);
    assert.equal(await copy.text(), 'landed POST payload');
  });
  assert.deepEqual(p.seen.map(([, method, target]) => [method, target]), [['POST', `http://127.0.0.1:${origin.port}/to-direct`]]);
  assert.deepEqual(origin.seen.map(([host, method, path, body, authorization, , cookie]) => [host, method, path, body, authorization, cookie]), [
    ['localhost', 'POST', '/to-proxy', 'payload', 'secret', 'sid=1'],
    ['127.0.0.1', 'POST', '/to-direct', 'payload', null, null],
    ['localhost', 'POST', '/land', 'payload', null, null],
  ]);
});

bunTest('a 303 turns the request into a GET without its body; manual returns the redirect, error rejects', async () => {
  const origin = await redirector();
  await withFetch(new HostRoutes(await deadUrl()), async (fetch) => {
    const url = `http://localhost:${origin.port}/see-other`;
    const headers = { 'content-type': 'text/plain', 'content-encoding': 'identity', 'content-language': 'en', 'content-location': '/body' };
    const init = { method: 'POST', body: 'payload', headers };
    const followed = await fetch(url, init);
    assert.equal(await followed.text(), 'landed GET ');
    const manual = await fetch(url, { ...init, redirect: 'manual' });
    assert.equal(manual.status, 303);
    assert.equal(manual.redirected, false);
    await assert.rejects(fetch(url, { ...init, redirect: 'error' }));
  });
  const sent = ['content-encoding', 'content-language', 'content-location'];
  assert.deepEqual(origin.seen.map(([, method, path, body, , type, , named]) => [method, path, body, type, named]), [
    ['POST', '/see-other', 'payload', 'text/plain', sent],
    ['GET', '/land', '', null, []],
    ['POST', '/see-other', 'payload', 'text/plain', sent],
    ['POST', '/see-other', 'payload', 'text/plain', sent],
  ]);
});

bunTest("a 303 keeps a HEAD a HEAD, and a Request's own redirect mode is followed", async () => {
  const origin = await redirector();
  await withFetch(new HostRoutes(await deadUrl()), async (fetch) => {
    const url = `http://localhost:${origin.port}/see-other`;
    const head = await fetch(url, { method: 'HEAD' });
    assert.equal(head.status, 200);
    const manual = await fetch(new Request(url, { redirect: 'manual' }));
    assert.equal(manual.status, 303);
  });
  assert.deepEqual(origin.seen.map(([, method, path]) => [method, path]), [
    ['HEAD', '/see-other'],
    ['HEAD', '/land'],
    ['GET', '/see-other'],
  ]);
});

for (const body of [undefined, null]) {
  bunTest(`a Request's body goes again through each 307 and 308, with an init body of ${body}`, async () => {
    const p = await proxy();
    const origin = await redirector();
    await withFetch(new HostRoutes(p.url), async (fetch) => {
      const request = new Request(`http://localhost:${origin.port}/to-proxy`, { method: 'POST', body: 'payload' });
      assert.equal(await (await fetch(request, { body })).text(), 'landed POST payload');
    });
    assert.deepEqual(origin.seen.map(([host, method, path, body]) => [host, method, path, body]), [
      ['localhost', 'POST', '/to-proxy', 'payload'],
      ['127.0.0.1', 'POST', '/to-direct', 'payload'],
      ['localhost', 'POST', '/land', 'payload'],
    ]);
  });
}

for (const [form, init, type] of [
  ['a typed Blob', { body: new Blob(['payload'], { type: 'text/x-kept' }) }, 'text/x-kept'],
  ['a typed Blob and a Content-Type', { body: new Blob(['payload'], { type: 'text/x-kept' }), headers: { 'content-type': 'text/x-dropped' } }, 'text/x-kept'],
  ['bytes and a Content-Type', { body: new TextEncoder().encode('payload'), headers: { 'content-type': 'text/x-dropped' } }, null],
]) {
  bunTest(`a Request with ${form} keeps the first hop's Content-Type through a 308 beside init headers`, async () => {
    const origin = await redirector();
    await withFetch(new HostRoutes(await deadUrl()), async (fetch) => {
      const request = new Request(`http://localhost:${origin.port}/to-direct`, { method: 'POST', ...init });
      assert.equal(await (await fetch(request, { headers: { 'x-extra': '1' } })).text(), 'landed POST payload');
    });
    assert.deepEqual(origin.seen.map(([, method, path, body, , seen]) => [method, path, body, seen]), [
      ['POST', '/to-direct', 'payload', type],
      ['POST', '/land', 'payload', type],
    ]);
  });
}

bunTest("a Request's stream body of mixed chunks goes again through a 308", async () => {
  const origin = await redirector();
  await withFetch(new HostRoutes(await deadUrl()), async (fetch) => {
    const body = new ReadableStream({
      start(c) {
        c.enqueue(new TextEncoder().encode('a').buffer);
        c.enqueue(new DataView(new TextEncoder().encode('b').buffer));
        c.enqueue('c');
        c.enqueue(new TextEncoder().encode('d'));
        c.close();
      },
    });
    const request = new Request(`http://localhost:${origin.port}/to-direct`, { method: 'POST', body, duplex: 'half' });
    assert.equal(await (await fetch(request)).text(), 'landed POST abcd');
  });
  assert.deepEqual(origin.seen.map(([, method, path, body]) => [method, path, body]), [
    ['POST', '/to-direct', 'abcd'],
    ['POST', '/land', 'abcd'],
  ]);
});

bunTest('a method in mixed case goes upper-cased, or throws', async () => {
  const p = await proxy();
  await withFetch(new FixedRoutes([p.url]), async (fetch) => {
    assert.equal(await (await fetch(plainUrl('/delete'), { method: 'Delete' })).text(), 'origin saw /delete');
    assert.equal(await (await fetch(plainUrl('/post'), { method: 'pOsT', body: 'x' })).text(), 'origin saw /post');
    await assert.rejects(fetch(plainUrl('/patch'), { method: 'Patch', body: 'x' }), { code: 'ERR_INVALID_ARG_VALUE' });
  });
  assert.deepEqual(originSeen.slice(-2), [
    ['DELETE', '/delete', ''],
    ['POST', '/post', 'x'],
  ]);
});

bunTest('a redirect within the origin keeps Authorization and resolves a relative Location', async () => {
  const origin = await redirector();
  await withFetch(new HostRoutes(await deadUrl()), async (fetch) => {
    const response = await fetch(`http://localhost:${origin.port}/same`, { headers: { authorization: 'secret' } });
    assert.equal(await response.text(), 'landed GET ');
    assert.equal(response.url, `http://localhost:${origin.port}/land`);
  });
  assert.deepEqual(origin.seen.map(([, , path, , authorization]) => [path, authorization]), [
    ['/same', 'secret'],
    ['/land', 'secret'],
  ]);
});

bunTest("a 301 or 302 turns a POST into a GET, and leaves any other method and its body", async () => {
  const origin = await redirector();
  await withFetch(new HostRoutes(await deadUrl()), async (fetch) => {
    const base = `http://localhost:${origin.port}`;
    assert.equal(await (await fetch(`${base}/moved`, { method: 'POST', body: 'payload' })).text(), 'landed GET ');
    assert.equal(await (await fetch(`${base}/found`, { method: 'POST', body: 'payload' })).text(), 'landed GET ');
    assert.equal(await (await fetch(`${base}/found`, { method: 'PUT', body: 'payload' })).text(), 'landed PUT payload');
  });
});

bunTest('a stream body fails a 301 and follows a 303 as a GET', async () => {
  const origin = await redirector();
  const stream = () => new ReadableStream({ start(c) { c.enqueue(new TextEncoder().encode('payload')); c.close(); } });
  await withFetch(new HostRoutes(await deadUrl()), async (fetch) => {
    const base = `http://localhost:${origin.port}`;
    await assert.rejects(fetch(`${base}/moved`, { method: 'POST', body: stream() }), {
      name: 'TypeError',
      message: /stream body/,
    });
    assert.equal(await (await fetch(`${base}/see-other`, { method: 'POST', body: stream() })).text(), 'landed GET ');
  });
  assert.deepEqual(origin.seen.map(([, method, path, body]) => [method, path, body]), [
    ['POST', '/moved', 'payload'],
    ['POST', '/see-other', 'payload'],
    ['GET', '/land', ''],
  ]);
});

bunTest('the 21st redirect and a redirect to another scheme fail; a 3xx with no Location is the response', async () => {
  const origin = await redirector();
  await withFetch(new HostRoutes(await deadUrl()), async (fetch) => {
    const base = `http://localhost:${origin.port}`;
    await assert.rejects(fetch(`${base}/loop`), { name: 'TypeError', message: /more than 20 redirects/ });
    await assert.rejects(fetch(`${base}/to-ftp`), { name: 'TypeError', message: /ftp:/ });
    const response = await fetch(`${base}/no-location`);
    assert.equal(response.status, 302);
    assert.equal(response.redirected, false);
  });
  assert.equal(origin.seen.filter(([, , path]) => path === '/loop').length, 21);
});

bunTest('close() lets a request under way follow its redirects', async () => {
  const p = await proxy();
  const origin = await redirector();
  await withFetch(new HostRoutes(p.url), async (fetch, client) => {
    const pending = fetch(`http://localhost:${origin.port}/slow-redirect`);
    setTimeout(() => client.close(), 100);
    assert.equal(await (await pending).text(), 'landed GET ');
  });
  assert.deepEqual(p.seen.map(([, method, target]) => [method, target]), [['GET', `http://127.0.0.1:${origin.port}/land`]]);
});

bunTest('close() during a request closes its connection once the request has its response', async () => {
  const p = await proxy();
  const origin = await redirector();
  await withFetch(new HostRoutes(p.url), async (fetch, client) => {
    const pending = fetch(`http://127.0.0.1:${origin.port}/slow`);
    setTimeout(() => client.close(), 100);
    assert.equal(await (await pending).text(), 'slow');
    const deadline = Date.now() + 2000;
    while (p.state.closed < 1 && Date.now() < deadline) await new Promise((resolve) => setTimeout(resolve, 20));
    assert.equal(p.state.closed, 1);
  });
});

async function silentProxy() {
  const state = { requests: 0 };
  const server = net.createServer((client) => {
    sockets.add(client);
    client.on('close', () => sockets.delete(client));
    client.on('error', () => {});
    client.once('data', () => (state.requests += 1));
  });
  await listen(server);
  servers.push(server);
  return { state, url: `http://127.0.0.1:${server.address().port}` };
}

for (const [what, init, rejection] of [
  ['a GET that times out', () => ({ signal: AbortSignal.timeout(600) }), { name: 'TimeoutError' }],
  ['a POST that times out', () => ({ method: 'POST', body: 'once', signal: AbortSignal.timeout(600) }), { name: 'TimeoutError' }],
  ['a GET the caller aborts', () => {
    const controller = new AbortController();
    setTimeout(() => controller.abort(new Error('caller')), 100);
    return { signal: controller.signal };
  }, { message: 'caller' }],
]) {
  bunTest(`a step that gives no answer keeps ${what}, and no later step takes it`, async () => {
    const silent = await silentProxy();
    const p = await proxy();
    await withFetch(new FixedRoutes([silent.url, p.url, 'direct']), async (fetch) => {
      await assert.rejects(fetch(plainUrl('/unanswered'), init()), rejection);
    });
    assert.equal(silent.state.requests, 1);
    assert.equal(p.seen.length, 0);
  });
}

bunTest('an abort reason with a connect code does not move to the next step', async () => {
  const silent = await silentProxy();
  const p = await proxy();
  let started = 0;
  const proxyAuth = { start: () => (started += 1, { respond: () => null }) };
  const controller = new AbortController();
  await withFetch(new FixedRoutes([silent.url, p.url]), async (fetch) => {
    const pending = fetch(tlsUrl('/stopped'), { signal: controller.signal });
    while (silent.state.requests === 0) await new Promise((resolve) => setTimeout(resolve, 10));
    const reason = Object.assign(new Error('stop'), { code: 'ECONNREFUSED' });
    controller.abort(reason);
    await assert.rejects(pending, (error) => error === reason || error.cause === reason);
  }, { proxyAuth });
  assert.equal(started, 1);
  assert.equal(p.seen.length, 0);
});

bunTest("an aborted Request's stream body is cancelled", async () => {
  const silent = await silentProxy();
  let cancelled;
  const done = new Promise((resolve) => (cancelled = resolve));
  const body = new ReadableStream({ start(c) { c.enqueue(new TextEncoder().encode('x')); }, cancel: () => cancelled('cancelled') });
  const request = new Request(plainUrl('/held'), { method: 'POST', body, duplex: 'half' });
  await withFetch(new FixedRoutes([silent.url]), async (fetch) => {
    await assert.rejects(fetch(request, { signal: AbortSignal.timeout(300) }), { name: 'TimeoutError' });
  });
  assert.equal(await Promise.race([done, new Promise((resolve) => setTimeout(() => resolve('open'), 500))]), 'cancelled');
});

bunTest("an init.signal of null takes the place of the Request's own", async () => {
  const controller = new AbortController();
  controller.abort(new Error('the request'));
  await withFetch(new FixedRoutes(['direct']), async (fetch) => {
    const request = new Request(`http://127.0.0.1:${plainPort}/unsignalled`, { signal: controller.signal });
    assert.equal(await (await fetch(request, { signal: null })).text(), 'origin saw /unsignalled');
  });
});

bunTest("an abort stops the read of a 307's endless Request body", async () => {
  const early = await listen(net.createServer((socket) => socket.once('data', () => {
    socket.write('HTTP/1.1 307 Temporary Redirect\r\nLocation: /land\r\nContent-Length: 0\r\n\r\n');
  })));
  servers.push(early);
  let pulls = 0;
  const body = new ReadableStream({
    async pull(c) {
      pulls += 1;
      await new Promise((resolve) => setTimeout(resolve, 5));
      c.enqueue(new Uint8Array(1024));
    },
  }, { highWaterMark: 0 });
  const request = new Request(`http://127.0.0.1:${early.address().port}/endless`, { method: 'POST', body, duplex: 'half' });
  await withFetch(new FixedRoutes(['direct']), async (fetch) => {
    await assert.rejects(fetch(request, { signal: AbortSignal.timeout(200) }), { name: 'TimeoutError' });
  });
  await new Promise((resolve) => setTimeout(resolve, 100));
  const after = pulls;
  await new Promise((resolve) => setTimeout(resolve, 200));
  assert.equal(pulls, after);
});

bunTest('a step that answers with a slow body is not replaced', async () => {
  const slowBody = await listen(
    http.createServer((req, res) => {
      res.writeHead(200, { 'content-type': 'text/plain' });
      res.write('head ');
      setTimeout(() => res.end('then body'), 400);
    }),
  );
  servers.push(slowBody);
  await withFetch(
    new FixedRoutes(['direct', await deadUrl()]),
    async (fetch) => {
      const response = await fetch(`http://127.0.0.1:${slowBody.address().port}/`);
      assert.equal(await response.text(), 'head then body');
    },
  );
});

bunTest('an https: proxy takes http: forwarded and https: through CONNECT, under the tls option', async () => {
  const p = await proxy({ secure: true });
  await withFetch(new FixedRoutes([p.url]), async (fetch) => {
    assert.equal(await (await fetch(plainUrl('/sf'))).text(), 'origin saw /sf');
    assert.equal(await (await fetch(tlsUrl('/st'))).text(), 'origin saw /st');
  });
  assert.deepEqual(
    p.seen.map(([, method, target]) => [method, target]),
    [
      ['GET', plainUrl('/sf')],
      ['CONNECT', `origin.test:${tlsPort}`],
    ],
  );
});

bunTest("an https: proxy whose certificate the tls option does not accept fails, and is not handed on", async () => {
  const p = await proxy({ secure: true });
  const next = await proxy();
  await withFetch(
    new FixedRoutes([p.url, next.url]),
    async (fetch) => {
      await assert.rejects(fetch(plainUrl('/bad')), { code: 'DEPTH_ZERO_SELF_SIGNED_CERT' });
    },
    { tls: undefined },
  );
  assert.equal(p.seen.length, 0);
  assert.equal(next.seen.length, 0);
});

test('a PAC route, run by QuickJS, sends the request to the proxy the script names', {
  skip: (!onBun && 'needs Bun') || (process.platform !== 'linux' && 'KDE settings are read on Linux'),
}, async () => {
  const p = await proxy();
  const dir = mkdtempSync(join(tmpdir(), 'system-proxy-fetch-'));
  try {
    writeFileSync(join(dir, 'kioslaverc'), '[Proxy Settings]\nProxyType=2\nProxy Config Script=http://wpad.example/proxy.pac\n');
    const script = `function FindProxyForURL(u, h) { return "PROXY ${p.url.replace('http://', '')}; DIRECT"; }`;
    const child = `
import { SystemProxyFetch } from ${JSON.stringify(new URL('../dist/bun.mjs', import.meta.url).href)};
const client = new SystemProxyFetch({ pac: 'quickjs', script: ${JSON.stringify(script)}, precedence: 'ignore', watch: false });
const response = await client.fetch(${JSON.stringify(plainUrl('/pac'))});
console.log(await response.text());
client.close();
`;
    const result = await new Promise((resolve, reject) => {
      const spawned = spawn(process.execPath, ['-e', child], {
        env: { ...process.env, XDG_CURRENT_DESKTOP: 'KDE', XDG_CONFIG_HOME: dir, XDG_CONFIG_DIRS: '/nonexistent' },
        timeout: 15_000,
      });
      let stdout = '';
      let stderr = '';
      spawned.stdout.on('data', (chunk) => (stdout += chunk));
      spawned.stderr.on('data', (chunk) => (stderr += chunk));
      spawned.on('error', reject);
      spawned.on('close', () => resolve({ stdout, stderr }));
    });
    assert.equal(result.stdout.trim(), 'origin saw /pac', result.stderr);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
  assert.deepEqual(p.seen.map(([, method, target]) => [method, target]), [['GET', plainUrl('/pac')]]);
});

bunTest('a Proxy-Authorization of the caller\'s is refused, in init or on a Request', async () => {
  const p = await proxy();
  await withFetch(new FixedRoutes([p.url]), async (fetch) => {
    const headers = { 'proxy-authorization': 'Basic eDp5' };
    await assert.rejects(fetch(tlsUrl('/pa'), { headers }), { code: 'ERR_INVALID_ARG_VALUE' });
    await assert.rejects(fetch(new Request(tlsUrl('/pa'), { headers })), { code: 'ERR_INVALID_ARG_VALUE' });
  });
  assert.equal(p.seen.length, 0);
});

bunTest('basicAuth answers a 407 to CONNECT, and the request goes again with the answer', async () => {
  const expected = `Basic ${Buffer.from('u:p').toString('base64')}`;
  const p = await proxy({ require: expected });
  const asked = [];
  const proxyAuth = basicAuth((request) => {
    asked.push([request.target, request.realm, request.forwarded]);
    return { username: 'u', password: 'p' };
  });
  await withFetch(new FixedRoutes([p.url]), async (fetch) => {
    const response = await fetch(new Request(tlsUrl('/basic'), { method: 'POST', body: 'payload' }));
    assert.equal(await response.text(), 'origin saw /basic');
  }, { proxyAuth });
  assert.deepEqual(asked, [[`origin.test:${tlsPort}`, 'r', false]]);
  assert.deepEqual(p.seen.map(([, method, , authorization]) => [method, authorization]), [
    ['CONNECT', undefined],
    ['CONNECT', expected],
  ]);
  assert.deepEqual(originSeen.at(-1), ['POST', '/basic', 'payload']);
});

bunTest("proxyAuth's initial answer goes with the first CONNECT, and basicAuth is told the passwordState", async () => {
  const p = await proxy({ require: 'Token first' });
  const proxyAuth = { start: () => ({ initial: () => 'Token first', respond: () => null }) };
  await withFetch(new FixedRoutes([p.url]), async (fetch) => {
    assert.equal(await (await fetch(tlsUrl('/initial'))).text(), 'origin saw /initial');
  }, { proxyAuth });
  assert.deepEqual(p.seen.map(([, method, , authorization]) => [method, authorization]), [['CONNECT', 'Token first']]);

  const locked = await proxy({ require: `Basic ${Buffer.from('u:p').toString('base64')}` });
  const routes = new FixedRoutes([locked.url.replace('//', '//u@')]);
  routes.passwordState = () => 'in-keychain';
  const states = [];
  const basic = basicAuth(({ passwordState }) => {
    states.push(passwordState);
    return { username: 'u', password: 'p' };
  });
  await withFetch(routes, async (fetch) => {
    assert.equal(await (await fetch(tlsUrl('/state'))).text(), 'origin saw /state');
  }, { proxyAuth: basic });
  assert.deepEqual(states, ['in-keychain']);
});

bunTest('proxyAuth is not started for a direct step', async () => {
  let started = 0;
  const proxyAuth = { start: () => (started += 1, { respond: async () => 'Token x' }) };
  await withFetch(new FixedRoutes(['direct']), async (fetch) => {
    assert.equal(await (await fetch(`http://127.0.0.1:${plainPort}/direct-auth`)).text(), 'origin saw /direct-auth');
    assert.equal(await (await fetch(`https://127.0.0.1:${tlsPort}/direct-auth`)).text(), 'origin saw /direct-auth');
  }, { proxyAuth, answerForwarded407: true });
  assert.equal(started, 0);
});

bunTest('watchError is the watcher\'s last failed re-read', async () => {
  const routes = new FixedRoutes(['direct']);
  await withFetch(routes, (_fetch, client) => {
    assert.equal(client.watchError, null);
    routes.error = new Error('re-read failed');
    assert.equal(client.watchError, routes.error);
  });
});

bunTest('negotiateAuth sends a Kerberos token in answer to a 407 Negotiate', async () => {
  const p = await proxy({ require: 'Negotiate dG9rZW4=', challenge: 'Negotiate' });
  const spns = [];
  const kerberos = {
    GSS_MECH_OID_KRB5: 1,
    GSS_MECH_OID_SPNEGO: 2,
    async initializeClient(spn, { mechOID }) {
      spns.push([spn, mechOID]);
      return { step: async () => 'dG9rZW4=' };
    },
  };
  await withFetch(new FixedRoutes([p.url]), async (fetch) => {
    assert.equal(await (await fetch(tlsUrl('/kerberos'))).text(), 'origin saw /kerberos');
  }, { proxyAuth: negotiateAuth({ mechanism: 'kerberos', kerberos }) });
  assert.deepEqual(spns, [[process.platform === 'win32' ? 'HTTP/127.0.0.1' : 'HTTP@127.0.0.1', 1]]);
});

bunTest('a 407 proxyAuth gives up on fails with ERR_PROXY_TUNNEL, after at most three answers', async () => {
  const p = await proxy({ require: 'Basic never' });
  let answers = 0;
  const proxyAuth = {
    start: () => ({
      async respond(challenges, sameConnection) {
        assert.deepEqual([challenges, sameConnection], [['Basic realm="r"'], false]);
        answers += 1;
        return 'Basic wrong';
      },
    }),
  };
  await withFetch(new FixedRoutes([p.url]), async (fetch) => {
    await assert.rejects(fetch(tlsUrl('/never')), { code: 'ERR_PROXY_TUNNEL', statusCode: 407 });
  }, { proxyAuth });
  assert.equal(answers, 3);
  assert.equal(p.seen.length, 4);
});

for (const [what, session] of [
  ['initial()', () => ({ initial: () => new Promise(() => {}), respond: async () => undefined })],
  ['respond()', () => ({ respond: () => new Promise(() => {}) })],
]) {
  bunTest(`an abort ends a request whose ${what} has yet to answer`, async () => {
    const p = await proxy({ require: 'Basic never', requireForwarded: 'Basic never' });
    const signals = [];
    const proxyAuth = { start: (_proxy, _target, { signal }) => (signals.push(signal), session()) };
    await withFetch(new FixedRoutes([p.url]), async (fetch) => {
      for (const url of [tlsUrl('/held'), plainUrl('/held')]) {
        await assert.rejects(fetch(url, { signal: AbortSignal.timeout(200) }), { name: 'TimeoutError' }, url);
      }
    }, { proxyAuth, answerForwarded407: true });
    assert.equal(signals.length, 2);
    assert.ok(signals.every((signal) => signal.aborted));
  });
}

bunTest('basicAuth answers a 407 to a forwarded http: request, and the request goes again', async () => {
  const expected = `Basic ${Buffer.from('u:p').toString('base64')}`;
  const p = await proxy({ requireForwarded: expected });
  const asked = [];
  const proxyAuth = basicAuth((request) => {
    asked.push([request.target, request.realm, request.forwarded]);
    return { username: 'u', password: 'p' };
  });
  await withFetch(new FixedRoutes([p.url]), async (fetch) => {
    const response = await fetch(new Request(plainUrl('/forwarded'), { method: 'POST', body: 'payload' }));
    assert.equal(await response.text(), 'origin saw /forwarded');
  }, { proxyAuth, answerForwarded407: true });
  assert.deepEqual(asked, [[`origin.test:${plainPort}`, 'r', true]]);
  assert.deepEqual(p.seen.map(([, method, , authorization]) => [method, authorization]), [
    ['POST', undefined],
    ['POST', expected],
  ]);
  assert.deepEqual(originSeen.at(-1), ['POST', '/forwarded', 'payload']);
});

bunTest('negotiateAuth sends a Kerberos token in answer to a 407 Negotiate to a forwarded request', async () => {
  const p = await proxy({ requireForwarded: 'Negotiate dG9rZW4=', challenge: 'Negotiate' });
  const kerberos = {
    GSS_MECH_OID_KRB5: 1,
    GSS_MECH_OID_SPNEGO: 2,
    async initializeClient() {
      return { step: async () => 'dG9rZW4=' };
    },
  };
  await withFetch(new FixedRoutes([p.url]), async (fetch) => {
    assert.equal(await (await fetch(plainUrl('/kerberos-forwarded'))).text(), 'origin saw /kerberos-forwarded');
  }, { proxyAuth: negotiateAuth({ mechanism: 'kerberos', kerberos }), answerForwarded407: true });
  assert.deepEqual(p.seen.map(([, , , authorization]) => authorization), [undefined, 'Negotiate dG9rZW4=']);
});

bunTest('a forwarded 407 that proxyAuth gives up on, or answers three times, is the response', async () => {
  const p = await proxy({ requireForwarded: 'Basic never' });
  let answers = 0;
  const proxyAuth = (answer) => ({
    start: () => ({
      async respond(challenges, sameConnection) {
        assert.deepEqual([challenges, sameConnection], [['Basic realm="r"'], false]);
        answers += 1;
        return answer;
      },
    }),
  });
  await withFetch(new FixedRoutes([p.url]), async (fetch) => {
    const response = await fetch(plainUrl('/never'));
    assert.equal(response.status, 407);
    assert.equal(response.headers.get('proxy-authenticate'), 'Basic realm="r"');
  }, { proxyAuth: proxyAuth('Basic wrong'), answerForwarded407: true });
  assert.equal(answers, 3);
  assert.equal(p.seen.length, 4);
  answers = 0;
  await withFetch(new FixedRoutes([p.url]), async (fetch) => {
    assert.equal((await fetch(plainUrl('/give-up'))).status, 407);
  }, { proxyAuth: proxyAuth(undefined), answerForwarded407: true });
  assert.equal(answers, 1);
  assert.equal(p.seen.length, 5);
});

bunTest('a forwarded 407 is the response, and proxyAuth is not started, unless answerForwarded407 is set', async () => {
  const p = await proxy({ requireForwarded: 'Basic yes' });
  let started = 0;
  const proxyAuth = { start: () => ((started += 1), { respond: async () => 'Basic yes' }) };
  await withFetch(new FixedRoutes([p.url]), async (fetch) => {
    assert.equal((await fetch(plainUrl('/default-off'))).status, 407);
  }, { proxyAuth });
  assert.equal(started, 0);
  assert.equal(p.seen.length, 1);
  await withFetch(new FixedRoutes([p.url]), async (fetch) => {
    assert.equal((await fetch(plainUrl('/opted-in'))).status, 200);
  }, { proxyAuth, answerForwarded407: true });
  assert.equal(started, 1);
});

for (const scheme of ['http', 'https']) {
  bunTest(`${scheme}: a request refused after the proxy's 407 does not go to the next step`, async () => {
    const answering = net.createServer((socket) => socket.once('data', () => {
      socket.end('HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm="r"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n');
      answering.close();
    }));
    await listen(answering);
    const proxyAuth = { start: () => ({ respond: async () => 'Basic eDp5' }) };
    const before = originSeen.length;
    const port = scheme === 'http' ? plainPort : tlsPort;
    await withFetch(new FixedRoutes([`http://127.0.0.1:${answering.address().port}`, 'direct']), async (fetch) => {
      await assert.rejects(fetch(`${scheme}://127.0.0.1:${port}/after-407`, { method: 'POST', body: 'x' }), { code: 'ECONNREFUSED' });
    }, { proxyAuth, answerForwarded407: true });
    assert.equal(originSeen.length, before);
  });
}

bunTest('a forwarded request with a stream body is not answered, and the 407 is the response', async () => {
  const p = await proxy({ requireForwarded: 'Basic never' });
  let started = 0;
  const proxyAuth = { start: () => ((started += 1), { respond: async () => 'Basic never' }) };
  const stream = new ReadableStream({ start(c) { c.enqueue(new TextEncoder().encode('payload')); c.close(); } });
  await withFetch(new FixedRoutes([p.url]), async (fetch) => {
    assert.equal((await fetch(plainUrl('/stream'), { method: 'POST', body: stream })).status, 407);
  }, { proxyAuth, answerForwarded407: true });
  assert.equal(started, 0);
  assert.equal(p.seen.length, 1);
});

bunTest('a proxyAuth that is not one throws', () => {
  assert.throws(() => new SystemProxyFetch({ routes: new FixedRoutes(['direct']), proxyAuth: {} }), {
    code: 'ERR_INVALID_ARG_VALUE',
  });
});

test('a watcher option beside routes throws', () => {
  for (const option of [{ bypass: 'x.example' }, { autoConfig: { script: 'function FindProxyForURL(){return "DIRECT"}' } }]) {
    assert.throws(() => new SystemProxyFetch({ routes: new FixedRoutes(['direct']), ...option }), {
      code: 'ERR_INVALID_ARG_VALUE',
    });
  }
});

test('an option Bun cannot honor, or none the class has, throws', () => {
  for (const [option, pattern] of [
    [{ connectTimeout: 5000 }, /does not support the connectTimeout option/],
    [{ proxyTls: {} }, /does not support the proxyTls option/],
    [{ requestTls: {} }, /does not support the requestTls option/],
    [{ dispatcher: {} }, /does not support the dispatcher option/],
    [{ connetTimeout: 5000 }, /does not take the connetTimeout option/],
  ]) {
    assert.throws(() => new SystemProxyFetch({ routes: new FixedRoutes(['direct']), ...option }), {
      code: 'ERR_INVALID_ARG_VALUE',
      message: pattern,
    });
  }
  assert.doesNotThrow(() => {
    try {
      new SystemProxyFetch({ routes: new FixedRoutes(['direct']), connectTimeout: undefined, tls: undefined });
    } catch (error) {
      if (error.code === 'ERR_INVALID_ARG_VALUE') throw error;
    }
  });
});

bunTest('a unix request goes to the socket, not the proxy', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'unix-'));
  const socket = join(dir, 'origin.sock');
  const origin = Bun.serve({ unix: socket, fetch: () => new Response('via-socket') });
  let hits = 0;
  const proxy = await listen(net.createServer((client) => { hits += 1; client.destroy(); }));
  servers.push(proxy);
  const step = `http://127.0.0.1:${proxy.address().port}`;
  try {
    await withFetch(new FixedRoutes([step]), async (fetch) => {
      const response = await fetch('http://origin.test/x', { unix: socket });
      assert.equal(await response.text(), 'via-socket');
      assert.equal(hits, 0);
      await fetch(plainUrl('/control')).catch(() => {});
      assert.ok(hits > 0, 'the proxy is reachable for a request without unix');
    });
  } finally {
    origin.stop(true);
    rmSync(dir, { recursive: true, force: true });
  }
});

bunTest('a unix request takes no route, proxyAuth answer or proxy check', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'unix-'));
  const socket = join(dir, 'origin.sock');
  let status = 200;
  const origin = Bun.serve({
    unix: socket,
    fetch: (req) =>
      new Response(`via-socket ${req.headers.get('proxy-authorization')}`, {
        status,
        headers: { 'proxy-authenticate': 'Basic realm="x"' },
      }),
  });
  const proxyAuth = basicAuth(() => ({ username: 'u', password: 'p' }));
  try {
    await withFetch(new FixedRoutes(['socks5://127.0.0.1:1']), async (fetch) => {
      assert.equal(await (await fetch('http://origin.test/x', { unix: socket })).text(), 'via-socket null');
    });
    await withFetch(new FixedRoutes(['http://127.0.0.1:1']), async (fetch) => {
      const headers = { 'Proxy-Authorization': 'Basic eA==' };
      assert.equal(await (await fetch('http://origin.test/x', { unix: socket, headers })).text(), 'via-socket Basic eA==');
      status = 407;
      const refused = await fetch('http://origin.test/x', { unix: socket });
      assert.equal(refused.status, 407);
      assert.equal(await refused.text(), 'via-socket null');
    }, { proxyAuth, answerForwarded407: true });
  } finally {
    origin.stop(true);
    rmSync(dir, { recursive: true, force: true });
  }
});

bunTest('close() settles after a unix request whose session fails to open', async () => {
  const client = new SystemProxyFetch({ routes: new FixedRoutes(['direct']), tls: { ca: 5 } });
  await assert.rejects(client.fetch('http://origin.test/x', { unix: join(tmpdir(), 'none.sock') }), /TLSOptions\.ca/);
  const pending = new Promise((resolve) => setTimeout(() => resolve('pending'), 2_000).unref());
  assert.equal(await Promise.race([client.close().then(() => 'settled'), pending]), 'settled');
});

test('bypass and autoConfig reach the watcher', { skip: !onBun && 'needs Bun' }, async () => {
  const dead = await deadUrl();
  const script = `function FindProxyForURL(url, host) { return "PROXY ${new URL(dead).host}"; }`;
  const client = new SystemProxyFetch({ precedence: 'only', autoConfig: { script }, bypass: '127.0.0.1' });
  try {
    assert.equal(await (await client.fetch(`http://127.0.0.1:${plainPort}/bypassed`)).text(), 'origin saw /bypassed');
    await assert.rejects(client.fetch(`http://localhost:${plainPort}/proxied`), { code: 'ECONNREFUSED' });
  } finally {
    client.close();
  }
});
