
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import net from 'node:net';
import { Routes, usableSteps } from '../dist/core.mjs';
import { ProxyTunnelError, systemProxyFetch } from 'system-proxy-fetch/fetch';

const onBun = typeof Bun !== 'undefined';

const listen = (server) =>
  new Promise((resolve) => server.listen(0, '127.0.0.1', () => resolve(server)));

const servers = [];
const proxied = [];
let originPort;
let proxyUrl;

before(async () => {
  const origin = await listen(
    http.createServer(async (req, res) => {
      let body = '';
      for await (const chunk of req) body += chunk;
      const answer = () => res.end(`origin saw ${req.method} ${req.url}${body && ` ${body}`}`);
      if (req.url === '/slow') setTimeout(answer, 300);
      else if (req.url === '/endless') res.writeHead(200).write('a chunk, and no end');
      else answer();
    }),
  );
  originPort = origin.address().port;
  const proxy = await listen(
    http.createServer((req, res) => {
      proxied.push(req.url);
      const forwarded = http.request(req.url.replace('origin.test', '127.0.0.1'), { method: req.method }, (answer) => {
        res.writeHead(answer.statusCode, answer.headers);
        answer.pipe(res);
      });
      forwarded.on('error', () => res.destroy());
      req.pipe(forwarded);
    }),
  );
  proxyUrl = `http://127.0.0.1:${proxy.address().port}`;
  servers.push(origin, proxy);
});

after(() => {
  for (const server of servers) {
    server.closeAllConnections?.();
    server.close();
  }
});

class FixedRoutes extends Routes {
  constructor(steps) {
    super({ env: {}, precedence: 'ignore', watch: false });
    this.fixed = steps;
  }
  async resolve(url, speaks) {
    return { steps: usableSteps({ kind: 'steps', steps: this.fixed }, speaks), generation: 0 };
  }
}

const originUrl = (path) => `http://origin.test:${originPort}${path}`;

async function withFetch(fn) {
  const routes = new FixedRoutes([proxyUrl]);
  const client = systemProxyFetch({ routes });
  try {
    await fn(client.fetch, client);
  } finally {
    await client.close();
    routes.close();
  }
}

test('the export condition picks the module of the runtime', () => {
  const resolved = import.meta.resolve('system-proxy-fetch/fetch');
  assert.match(resolved, onBun ? /\/fetch-bun\.mjs$/ : /\/fetch\.mjs$/);
});

test('a request goes through the route and answers with the global Response', async () => {
  await withFetch(async (fetch) => {
    const response = await fetch(originUrl('/a'));
    assert.ok(response instanceof Response);
    assert.equal(await response.text(), 'origin saw GET /a');
    assert.equal(proxied.at(-1), originUrl('/a'));
  });
});

test('a global Request is taken as input, its method and body included', async () => {
  await withFetch(async (fetch) => {
    const response = await fetch(new Request(originUrl('/r'), { method: 'POST', body: 'x' }));
    assert.equal(await response.text(), 'origin saw POST /r x');
    assert.equal(proxied.at(-1), originUrl('/r'));
  });
});

test("init's members are read through its prototype chain, as the global fetch reads them", async () => {
  class Init {
    get method() {
      return 'PUT';
    }
    get body() {
      return 'g';
    }
    get dispatcher() {
      return {};
    }
  }
  await withFetch(async (fetch) => {
    const asRequest = await fetch(originUrl('/q'), new Request(originUrl('/elsewhere'), { method: 'POST', body: 'y' }));
    assert.equal(await asRequest.text(), 'origin saw POST /q y');
    const withGetters = await fetch(originUrl('/g'), new Init());
    assert.equal(await withGetters.text(), 'origin saw PUT /g g');
    assert.equal(proxied.at(-1), originUrl('/g'));
  });
});

test('a dispatcher, proxy or session in init does not take the request off its route', async () => {
  await withFetch(async (fetch) => {
    const response = await fetch(originUrl('/i'), { dispatcher: {}, proxy: 'http://127.0.0.1:9', session: {} });
    assert.equal(await response.text(), 'origin saw GET /i');
    assert.equal(proxied.at(-1), originUrl('/i'));
  });
});

test('the options both runtimes have are taken', async () => {
  const routes = new FixedRoutes([proxyUrl]);
  const proxyAuth = { start: () => ({ respond: () => null }) };
  const client = systemProxyFetch({ routes, proxyAuth, answerForwarded407: true });
  try {
    const response = await client.fetch(originUrl('/o'));
    assert.equal(await response.text(), 'origin saw GET /o');
    assert.equal(client.watchError, null);
  } finally {
    await client.close();
    routes.close();
  }
  await systemProxyFetch({ env: {}, precedence: 'ignore', watch: false }).close();
});

test('an option given as undefined is no option', async () => {
  const routes = new FixedRoutes([proxyUrl]);
  await systemProxyFetch({ routes, connectTimeout: undefined, tls: undefined, keepAlive: undefined }).close();
  routes.close();
});

test("watchError is the watcher's last failed re-read", async () => {
  const routes = new FixedRoutes([proxyUrl]);
  const client = systemProxyFetch({ routes });
  routes.error = new Error('re-read failed');
  assert.equal(client.watchError, routes.error);
  await client.close();
  routes.close();
});

test('on Deno, whose fetch ignores a dispatcher, it throws before it starts a watcher', { skip: onBun && 'Bun loads the Bun module' }, () => {
  globalThis.Deno = {};
  try {
    assert.throws(() => systemProxyFetch({ env: {}, precedence: 'ignore' }), { name: 'TypeError', message: /Deno/ });
  } finally {
    delete globalThis.Deno;
  }
});

test("on Bun, whose fetch ignores a dispatcher, Node's module throws before it starts a watcher", { skip: onBun && 'Bun loads the Bun module' }, () => {
  globalThis.Bun = {};
  try {
    assert.throws(() => systemProxyFetch({ env: {}, precedence: 'ignore' }), { name: 'TypeError', message: /Bun/ });
  } finally {
    delete globalThis.Bun;
  }
});

test('installed as the global fetch, it sends through the route', async () => {
  const global = globalThis.fetch;
  await withFetch(async (fetch) => {
    globalThis.fetch = fetch;
    try {
      const response = await globalThis.fetch(originUrl('/global'));
      assert.equal(await response.text(), 'origin saw GET /global');
      assert.equal(proxied.at(-1), originUrl('/global'));
    } finally {
      globalThis.fetch = global;
    }
  });
});

test('an instance made after another is installed as the global fetch takes its own route', async () => {
  const global = globalThis.fetch;
  await withFetch(async (fetch) => {
    globalThis.fetch = fetch;
    const routes = new FixedRoutes(['direct']);
    try {
      const later = systemProxyFetch({ routes });
      const seen = proxied.length;
      const response = await later.fetch(`http://127.0.0.1:${originPort}/later`);
      assert.equal(await response.text(), 'origin saw GET /later');
      assert.equal(proxied.length, seen);
      await later.close();
    } finally {
      globalThis.fetch = global;
      routes.close();
    }
  });
});

test('an option one of the runtimes lacks throws on every runtime', () => {
  const routes = new FixedRoutes([proxyUrl]);
  try {
    const options = { connectTimeout: 1000, proxyTls: {}, requestTls: {}, tls: {}, keepAlive: true };
    for (const [name, value] of Object.entries(options)) {
      assert.throws(() => systemProxyFetch({ routes, [name]: value }), { code: 'ERR_INVALID_ARG_VALUE' }, name);
    }
    for (const [name, taker, other] of [
      ['connectTimeout', /SystemProxyDispatcher/, /\(Bun\)/],
      ['tls', /\(Bun\)/, /SystemProxyDispatcher/],
      ['connetTimeout', /option$/, /use /],
      ['toString', /option$/, /use /],
    ]) {
      assert.throws(
        () => systemProxyFetch({ routes, [name]: 1 }),
        (error) => error.code === 'ERR_INVALID_ARG_VALUE' && taker.test(error.message) && !other.test(error.message),
        name,
      );
    }
  } finally {
    routes.close();
  }
});

test('a refused CONNECT rejects with a TypeError whose cause is a ProxyTunnelError', async () => {
  const refusing = await listen(net.createServer((socket) => socket.end('HTTP/1.1 403 No\r\nContent-Length: 0\r\n\r\n')));
  servers.push(refusing);
  const routes = new FixedRoutes([`http://127.0.0.1:${refusing.address().port}`]);
  const client = systemProxyFetch({ routes });
  try {
    const error = await client.fetch('https://origin.test/').then(() => assert.fail('a refused CONNECT answered'), (e) => e);
    assert.ok(error instanceof TypeError, String(error));
    assert.ok(error.cause instanceof ProxyTunnelError, String(error.cause));
    assert.equal(error.cause.statusCode, 403);
  } finally {
    await client.close();
    routes.close();
  }
});

test('an abort rejects with its reason', async () => {
  await withFetch(async (fetch) => {
    const reason = new Error('stop');
    const controller = new AbortController();
    const pending = fetch(originUrl('/slow'), { signal: controller.signal });
    controller.abort(reason);
    assert.equal(await pending.then(() => 'answered', (e) => e), reason);
  });
});

test('close settles once the requests under way have finished', async () => {
  const routes = new FixedRoutes([proxyUrl]);
  const client = systemProxyFetch({ routes });
  const response = client.fetch(originUrl('/slow'));
  await new Promise((resolve) => setTimeout(resolve, 50));
  let closed = false;
  const closing = client.close().then(() => (closed = true));
  await new Promise((resolve) => setTimeout(resolve, 50));
  assert.equal(closed, false);
  assert.equal(await (await response).text(), 'origin saw GET /slow');
  await closing;
  assert.ok(closed);
  routes.close();
});

test('close settles once a body that never ends is cancelled', async () => {
  const routes = new FixedRoutes([proxyUrl]);
  const client = systemProxyFetch({ routes });
  const response = await client.fetch(originUrl('/endless'));
  let closed = false;
  const closing = client.close().then(() => (closed = true));
  await new Promise((resolve) => setTimeout(resolve, 50));
  assert.equal(closed, onBun);
  await response.body.cancel();
  await closing;
  routes.close();
});

test('close refuses later requests', async () => {
  const routes = new FixedRoutes([proxyUrl]);
  const client = systemProxyFetch({ routes });
  await client.close();
  const error = await client.fetch(originUrl('/c')).then(
    () => assert.fail('a closed fetch answered'),
    (e) => e,
  );
  assert.ok(error instanceof TypeError);
  assert.equal(error.cause?.code, 'ERR_PROXY_CLOSED');
  routes.close();
});
