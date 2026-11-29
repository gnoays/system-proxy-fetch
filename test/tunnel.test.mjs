
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import tls from 'node:tls';
import { Socks5ProxyAgent, fetch as undiciFetch, request } from 'undici';
import { RouteError, Routes } from '../dist/core.mjs';
import { SystemProxyDispatcher, ProxyTunnelError, basicAuth, negotiateAuth } from '../dist/undici.mjs';
import { systemProxyAgent } from '../dist/agent.mjs';
import { chunkedReader, openTunnel, proxyAddress } from '../dist/tunnel.mjs';
import { restoreRequest, rewriteHeader, saveRequest } from '../dist/request.mjs';
import { createHash, createHmac } from 'node:crypto';
import { once } from 'node:events';
import Stream, { Readable } from 'node:stream';
import dns from 'node:dns';
import { createReadStream } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { selfSigned } from './certs.mjs';
import { ntlmAuth } from '../examples/ntlm-proxy-auth.mjs';

const listen = (server) =>
  new Promise((resolve) => server.listen(0, '127.0.0.1', () => resolve(server)));

const servers = [];
const sockets = new Set();
const originSeen = [];
let tlsPort;
let plainPort;
let originCert;

before(async () => {
  const { key, cert } = selfSigned('origin.test');
  originCert = cert;
  const tlsOrigin = await listen(
    https.createServer({ key, cert }, (req, res) => {
      originSeen.push(req.url);
      res.end(`origin saw ${req.url}`);
    }),
  );
  const plainOrigin = await listen(
    http.createServer((req, res) => {
      originSeen.push(req.url);
      res.end(`origin saw ${req.url}`);
    }),
  );
  servers.push(tlsOrigin, plainOrigin);
  tlsPort = tlsOrigin.address().port;
  plainPort = plainOrigin.address().port;
});

after(() => {
  for (const socket of sockets) socket.destroy();
  for (const server of servers) {
    server.closeAllConnections?.();
    server.close();
  }
});

async function scriptedProxy(decide, { secure = false, host = '127.0.0.1' } = {}) {
  const seen = [];
  const targets = [];
  let connections = 0;
  const accept = (client) => {
    const connection = ++connections;
    let buffer = '';
    sockets.add(client);
    client.on('close', () => sockets.delete(client));
    client.on('error', () => {});
    const onData = (chunk) => {
      buffer += chunk.toString('latin1');
      const end = buffer.indexOf('\r\n\r\n');
      if (end === -1) return;
      const [line, ...lines] = buffer.slice(0, end).split('\r\n');
      buffer = buffer.slice(end + 4);
      const [method, target] = line.split(' ');
      const authorization = lines
        .find((header) => /^proxy-authorization:/i.test(header))
        ?.replace(/^[^:]*:\s*/, '');
      seen.push([connection, method, authorization]);
      const hostHeader = lines.find((header) => /^host:/i.test(header))?.replace(/^[^:]*:\s*/, '');
      targets.push([target, hostHeader]);
      if (method !== 'CONNECT') {
        client.off('data', onData);
        const forwarded = http.get(target.replace('origin.test', '127.0.0.1'), (res) => {
          client.write(`HTTP/1.1 ${res.statusCode} OK\r\nConnection: close\r\n\r\n`);
          res.pipe(client);
        });
        forwarded.on('error', () => client.destroy());
        return;
      }
      const answer = decide(authorization, seen.length - 1);
      if (answer === 'ok') {
        client.off('data', onData);
        const upstream = net.connect(Number(target.split(':').pop()), '127.0.0.1', () => {
          client.write('HTTP/1.1 200 Connection Established\r\n\r\n');
          client.pipe(upstream);
          upstream.pipe(client);
        });
        sockets.add(upstream);
        upstream.on('error', () => client.destroy());
        return;
      }
      const reason = answer.status === 407 ? 'Proxy Authentication Required' : 'Forbidden';
      const challenge = answer.challenge ? `Proxy-Authenticate: ${answer.challenge}\r\n` : '';
      const body = answer.body ?? 'denied';
      const close = answer.close
        ? 'Connection: close\r\n'
        : answer.proxyConnectionClose
          ? 'Proxy-Connection: close\r\n'
          : '';
      const framed = !answer.chunked
        ? `Content-Length: ${body.length}\r\n\r\n${body}`
        : body.endsWith('\n')
          ? `Transfer-Encoding: chunked\r\n\r\n${body}`
          : `Transfer-Encoding: chunked\r\n\r\n${body.length.toString(16)};ext=1\r\n${body}\r\n0\r\nX-Trailer: t\r\n\r\n`;
      const response = `HTTP/1.1 ${answer.status} ${reason}\r\n${challenge}${close}${framed}`;
      if (answer.close) client.end(response);
      else client.write(response);
    };
    client.on('data', onData);
  };
  const credentials = secure ? selfSigned('proxy.test') : null;
  const server = secure ? tls.createServer(credentials, accept) : net.createServer(accept);
  await new Promise((resolve) => server.listen(0, host, resolve));
  servers.push(server);
  const scheme = secure ? 'https' : 'http';
  const authority = host.includes(':') ? `[${host}]` : host;
  return { url: `${scheme}://user:pass@${authority}:${server.address().port}`, seen, targets, cert: credentials?.cert };
}

const trustProxyOnly = (cert) => ({ ca: cert, checkServerIdentity: () => undefined });

const ipv6 = await new Promise((resolve) => {
  const probe = net.createServer().on('error', () => resolve(false));
  probe.listen(0, '::1', () => probe.close(() => resolve(true)));
});

function recording(answers, initial) {
  const calls = [];
  const auth = {
    start(proxy, target) {
      calls.push(['start', proxy.hostname, target]);
      let next = 0;
      return {
        ...(initial !== undefined && { initial: async () => initial }),
        async respond(challenges, sameConnection) {
          calls.push([challenges, sameConnection]);
          return answers[next++];
        },
      };
    },
  };
  return { auth, calls };
}

class FixedRoutes extends Routes {
  constructor(steps) {
    super({ env: {}, precedence: 'ignore', watch: false });
    this.fixed = { kind: 'steps', steps };
  }
  async route() {
    return this.fixed;
  }
}

const tlsUrl = (path) => `https://origin.test:${tlsPort}${path}`;

async function viaAgent(steps, options, target, request = { rejectUnauthorized: false }) {
  const agent = systemProxyAgent({ routes: new FixedRoutes(steps), ...options });
  try {
    return await new Promise((resolve, reject) =>
      (target.startsWith('https:') ? https : http)
        .get(target, { agent, ...request }, (res) => {
          let text = '';
          res.on('data', (chunk) => (text += chunk));
          res.on('end', () => resolve(text));
        })
        .on('error', reject),
    );
  } finally {
    agent.destroy();
  }
}

async function viaFetch(steps, options, target) {
  const dispatcher = new SystemProxyDispatcher({
    routes: new FixedRoutes(steps),
    requestTls: { rejectUnauthorized: false },
    ...options,
  });
  try {
    const response = await request(target, { dispatcher });
    return await response.body.text();
  } finally {
    await dispatcher.destroy();
  }
}

const bounded = (name, fn) => test(name, { timeout: 10_000 }, fn);

const refused = (status) => (error) => {
  assert.ok(error instanceof ProxyTunnelError, `${error?.name}: ${error?.message}`);
  assert.equal(error.code, 'ERR_PROXY_TUNNEL');
  assert.equal(error.statusCode, status);
  assert.doesNotMatch(error.message, /user|:pass\b/);
  return true;
};

for (const [client, via] of [
  ['http.Agent', viaAgent],
  ['fetch', viaFetch],
]) {
  bounded(`${client}: a proxyAuth session answers 407s on the connection the proxy keeps`, async () => {
    const proxy = await scriptedProxy((authorization, index) =>
      authorization === 'Token second' ? 'ok' : { status: 407, challenge: index === 0 ? 'Token' : 'Token round-2' },
    );
    const { auth, calls } = recording(['Token first', 'Token second']);
    assert.equal(await via([proxy.url], { proxyAuth: auth }, tlsUrl('/rounds')), 'origin saw /rounds');
    assert.deepEqual(proxy.seen, [
      [1, 'CONNECT', 'Basic dXNlcjpwYXNz'],
      [1, 'CONNECT', 'Token first'],
      [1, 'CONNECT', 'Token second'],
    ]);
    assert.deepEqual(calls, [
      ['start', '127.0.0.1', `origin.test:${tlsPort}`],
      [['Token'], true],
      [['Token round-2'], true],
    ]);
  });

  bounded(`${client}: a proxy that closes after its 407 gets the next CONNECT on a new connection`, async () => {
    const proxy = await scriptedProxy((authorization) =>
      authorization === 'Token again' ? 'ok' : { status: 407, challenge: 'Token', close: true },
    );
    const { auth, calls } = recording(['Token again']);
    assert.equal(await via([proxy.url], { proxyAuth: auth }, tlsUrl('/closed')), 'origin saw /closed');
    assert.deepEqual(proxy.seen, [
      [1, 'CONNECT', 'Basic dXNlcjpwYXNz'],
      [2, 'CONNECT', 'Token again'],
    ]);
    assert.deepEqual(calls.at(-1), [['Token'], false]);
  });

  bounded(`${client}: a 407 with Proxy-Connection: close gets the next CONNECT on a new connection`, async () => {
    const proxy = await scriptedProxy((authorization) =>
      authorization === 'Token again' ? 'ok' : { status: 407, challenge: 'Token', proxyConnectionClose: true },
    );
    const { auth, calls } = recording(['Token again']);
    assert.equal(await via([proxy.url], { proxyAuth: auth }, tlsUrl('/proxy-connection-close')), 'origin saw /proxy-connection-close');
    assert.deepEqual(proxy.seen, [
      [1, 'CONNECT', 'Basic dXNlcjpwYXNz'],
      [2, 'CONNECT', 'Token again'],
    ]);
    assert.deepEqual(calls.at(-1), [['Token'], false]);
  });

  bounded(`${client}: a 407 with a chunked body keeps its connection for the next CONNECT`, async () => {
    const proxy = await scriptedProxy((authorization) =>
      authorization === 'Token again' ? 'ok' : { status: 407, challenge: 'Token', chunked: true },
    );
    const { auth, calls } = recording(['Token again']);
    assert.equal(await via([proxy.url], { proxyAuth: auth }, tlsUrl('/chunked')), 'origin saw /chunked');
    assert.deepEqual(proxy.seen, [
      [1, 'CONNECT', 'Basic dXNlcjpwYXNz'],
      [1, 'CONNECT', 'Token again'],
    ]);
    assert.deepEqual(calls.at(-1), [['Token'], true]);
  });

  bounded(`${client}: a 407 whose chunked framing does not parse gets the next CONNECT on a new connection`, async () => {
    const proxy = await scriptedProxy(
      (authorization) =>
        authorization === 'Token again' ? 'ok' : { status: 407, challenge: 'Token', chunked: true, body: 'zz\r\n' },
      { secure: true },
    );
    const { auth, calls } = recording(['Token again']);
    const options = { proxyAuth: auth, proxyTls: trustProxyOnly(proxy.cert) };
    assert.equal(await via([proxy.url], options, tlsUrl('/bad-chunks')), 'origin saw /bad-chunks');
    assert.deepEqual(proxy.seen.map(([connection]) => connection), [1, 2]);
    assert.deepEqual(calls.at(-1), [['Token'], false]);
  });

  bounded(`${client}: a challenge folded onto a second line reaches proxyAuth as one value`, async () => {
    const proxy = await scriptedProxy((authorization) =>
      authorization === 'Token again' ? 'ok' : { status: 407, challenge: 'Token\r\n  realm="folded"' },
    );
    const { auth, calls } = recording(['Token again']);
    assert.equal(await via([proxy.url], { proxyAuth: auth }, tlsUrl('/folded')), 'origin saw /folded');
    assert.deepEqual(calls.at(-1), [['Token realm="folded"'], true]);
  });

  bounded(`${client}: a proxy password with a malformed escape is sent as written`, async () => {
    const proxy = await scriptedProxy(() => 'ok');
    const url = proxy.url.replace('user:pass@', 'u%zz:p%zz%20x@');
    const plain = `http://origin.test:${plainPort}/bad-escape`;
    assert.equal(await via([url], {}, plain), 'origin saw /bad-escape');
    assert.equal(await via([url], {}, tlsUrl('/bad-escape')), 'origin saw /bad-escape');
    const sent = `Basic ${Buffer.from('u%zz:p%zz x').toString('base64')}`;
    assert.deepEqual(proxy.seen.map(([, method, authorization]) => [method, authorization]), [
      ['GET', sent],
      ['CONNECT', sent],
    ]);
  });

  bounded(`${client}: a session answers at most three 407s, and the request fails with the last`, async () => {
    const proxy = await scriptedProxy(() => ({ status: 407, challenge: 'Token' }));
    const { auth, calls } = recording(['Token 1', 'Token 2', 'Token 3', 'Token 4']);
    await assert.rejects(via([proxy.url], { proxyAuth: auth }, tlsUrl('/endless')), refused(407));
    assert.equal(proxy.seen.length, 4);
    assert.equal(calls.length, 1 + 3);
  });

  for (const answer of [undefined, null]) {
    bounded(`${client}: a session that answers ${answer} gives up and fails the request with the 407`, async () => {
      const proxy = await scriptedProxy(() => ({ status: 407, challenge: 'Unknown' }));
      const { auth } = recording([answer]);
      await assert.rejects(via([proxy.url], { proxyAuth: auth }, tlsUrl('/give-up')), refused(407));
      assert.equal(proxy.seen.length, 1);
    });
  }

  bounded(`${client}: without proxyAuth a 407 fails the request`, async () => {
    const proxy = await scriptedProxy(() => ({ status: 407, challenge: 'Basic realm="x"' }));
    await assert.rejects(via([proxy.url], {}, tlsUrl('/no-auth')), refused(407));
    assert.deepEqual(proxy.seen, [[1, 'CONNECT', 'Basic dXNlcjpwYXNz']]);
  });

  bounded(`${client}: a refused CONNECT fails the request and stays on its step`, async () => {
    const refusing = await scriptedProxy(() => ({ status: 403 }));
    const next = await scriptedProxy(() => 'ok');
    const seen = originSeen.length;
    await assert.rejects(via([refusing.url, next.url], {}, tlsUrl('/refused')), refused(403));
    assert.equal(refusing.seen.length, 1);
    assert.equal(next.seen.length, 0);
    assert.equal(originSeen.length, seen);
  });

  bounded(`${client}: initial() replaces the proxy URL's credentials on the first CONNECT`, async () => {
    const proxy = await scriptedProxy((authorization) => (authorization === 'Bearer early' ? 'ok' : { status: 407 }));
    const { auth } = recording([], 'Bearer early');
    assert.equal(await via([proxy.url], { proxyAuth: auth }, tlsUrl('/initial')), 'origin saw /initial');
    assert.deepEqual(proxy.seen, [[1, 'CONNECT', 'Bearer early']]);
  });

  bounded(`${client}: an initial() that answers undefined keeps the proxy URL's credentials`, async () => {
    const proxy = await scriptedProxy(() => 'ok');
    const auth = { start: () => ({ initial: async () => undefined, respond: async () => undefined }) };
    assert.equal(await via([proxy.url], { proxyAuth: auth }, tlsUrl('/initial-none')), 'origin saw /initial-none');
    assert.deepEqual(proxy.seen, [[1, 'CONNECT', basic('user', 'pass')]]);
  });

  bounded(`${client}: a Proxy-Authorization with a line break is refused before it is written`, async () => {
    const proxy = await scriptedProxy(() => ({ status: 407, challenge: 'Token' }));
    const { auth } = recording(['Token x\r\nX-Injected: 1']);
    await assert.rejects(via([proxy.url], { proxyAuth: auth }, tlsUrl('/inject')), /line break/);
    assert.equal(proxy.seen.length, 1);
  });

  bounded(`${client}: proxyAuth is not started for a direct step or a forwarded http: request`, async () => {
    const proxy = await scriptedProxy(() => 'ok');
    const { auth, calls } = recording([]);
    const plain = `http://origin.test:${plainPort}/forwarded`;
    assert.equal(await via([proxy.url], { proxyAuth: auth }, plain), 'origin saw /forwarded');
    assert.deepEqual(proxy.seen, [[1, 'GET', 'Basic dXNlcjpwYXNz']]);
    const direct = `http://127.0.0.1:${plainPort}/direct`;
    assert.equal(await via(['direct'], { proxyAuth: auth }, direct), 'origin saw /direct');
    assert.deepEqual(calls, []);
  });
}

const md5 = (text) => createHash('md5').update(text).digest('hex');
const DIGEST = { realm: 'proxy', nonce: 'b2f4a6c8', user: 'alice', password: 'secret' };

function digestAuth() {
  return {
    start(proxy, target) {
      return {
        async respond(challenges) {
          const challenge = challenges.find((value) => /^Digest\s/i.test(value));
          if (!challenge) return undefined;
          const field = (name) => new RegExp(`${name}="([^"]*)"`).exec(challenge)?.[1];
          const [realm, nonce, cnonce, nc] = [field('realm'), field('nonce'), 'c0ffee', '00000001'];
          const ha1 = md5(`${DIGEST.user}:${realm}:${DIGEST.password}`);
          const response = md5(`${ha1}:${nonce}:${nc}:${cnonce}:auth:${md5(`CONNECT:${target}`)}`);
          return `Digest username="${DIGEST.user}", realm="${realm}", nonce="${nonce}", uri="${target}", qop=auth, nc=${nc}, cnonce="${cnonce}", response="${response}"`;
        },
      };
    },
  };
}

function digestValid(authorization, target) {
  const field = (name) => new RegExp(`${name}="?([^",]*)"?`).exec(authorization ?? '')?.[1];
  if (!/^Digest\s/i.test(authorization ?? '') || field('uri') !== target) return false;
  const ha1 = md5(`${DIGEST.user}:${DIGEST.realm}:${DIGEST.password}`);
  const expected = md5(`${ha1}:${DIGEST.nonce}:${field('nc')}:${field('cnonce')}:auth:${md5(`CONNECT:${target}`)}`);
  return field('response') === expected;
}

const userOnly = (url) => url.replace('user:pass@', 'alice@');

for (const [client, via] of [
  ['http.Agent', viaAgent],
  ['fetch', viaFetch],
]) {
  bounded(`${client}: a Digest session answers the 407 to CONNECT with the target it was given`, async () => {
    const target = `origin.test:${tlsPort}`;
    const proxy = await scriptedProxy((authorization) =>
      digestValid(authorization, target)
        ? 'ok'
        : { status: 407, challenge: `Digest realm="${DIGEST.realm}", nonce="${DIGEST.nonce}", qop="auth"` },
    );
    assert.equal(await via([proxy.url], { proxyAuth: digestAuth() }, tlsUrl('/digest')), 'origin saw /digest');
    assert.equal(proxy.seen.length, 2);
  });

  bounded(`${client}: a proxy URL with a user name and no password sends no Basic on CONNECT`, async () => {
    const proxy = await scriptedProxy((authorization, index) => (index === 0 ? { status: 407, challenge: 'Basic' } : 'ok'));
    const users = [];
    const keychain = {
      start(proxy) {
        users.push(proxy.username);
        return { respond: async () => `Basic from-the-keychain-for-${proxy.username}` };
      },
    };
    assert.equal(await via([userOnly(proxy.url)], { proxyAuth: keychain }, tlsUrl('/user-only')), 'origin saw /user-only');
    assert.deepEqual(proxy.seen, [
      [1, 'CONNECT', undefined],
      [1, 'CONNECT', 'Basic from-the-keychain-for-alice'],
    ]);
    assert.deepEqual(users, ['alice']);
  });

  bounded(`${client}: a proxy URL with a user name and no password sends no Basic when forwarding`, async () => {
    const proxy = await scriptedProxy(() => 'ok');
    const plain = `http://origin.test:${plainPort}/forward-user-only`;
    assert.equal(await via([userOnly(proxy.url)], {}, plain), 'origin saw /forward-user-only');
    assert.deepEqual(proxy.seen, [[1, 'GET', undefined]]);
  });
}

class KeychainRoutes extends FixedRoutes {
  passwordState(step) {
    return new URL(step).username ? 'in-keychain' : null;
  }
}

for (const [client, via] of [
  ['http.Agent', viaAgent],
  ['fetch', viaFetch],
]) {
  bounded(`${client}: proxyAuth learns that the password is in the keychain`, async () => {
    const proxy = await scriptedProxy((authorization) => (authorization ? 'ok' : { status: 407, challenge: 'Basic' }));
    const url = userOnly(proxy.url);
    const contexts = [];
    const keychain = {
      start(proxy, target, context) {
        contexts.push(context);
        return { respond: async () => (context.passwordState === 'in-keychain' ? 'Basic looked-up' : undefined) };
      },
    };
    const routes = new KeychainRoutes([url]);
    assert.equal(await via([url], { routes, proxyAuth: keychain }, tlsUrl('/keychain')), 'origin saw /keychain');
    assert.deepEqual(
      contexts.map(({ signal, ...rest }) => ({ ...rest, aborted: signal.aborted })),
      [{ passwordState: 'in-keychain', forwarded: false, aborted: false }],
    );
  });

  bounded(`${client}: a 407 left unanswered says the password is in the keychain`, async () => {
    const proxy = await scriptedProxy(() => ({ status: 407, challenge: 'Basic' }));
    const url = userOnly(proxy.url);
    await assert.rejects(via([url], { routes: new KeychainRoutes([url]) }, tlsUrl('/keychain-407')), (error) => {
      refused(407)(error);
      assert.equal(error.passwordState, 'in-keychain');
      assert.match(error.message, /keychain.*; answer with proxyAuth$/);
      return true;
    });
    const proxyAuth = basicAuth(() => undefined);
    await assert.rejects(via([url], { routes: new KeychainRoutes([url]), proxyAuth }, tlsUrl('/keychain-407')), (error) => {
      refused(407)(error);
      assert.match(error.message, /keychain, which is not read$/);
      return true;
    });
  });
}

const basic = (user, password) => `Basic ${Buffer.from(`${user}:${password}`).toString('base64')}`;

for (const [client, via] of [
  ['http.Agent', viaAgent],
  ['fetch', viaFetch],
]) {
  bounded(`${client}: basicAuth asks for the keychain's password only when the proxy asks`, async () => {
    const proxy = await scriptedProxy((authorization) =>
      authorization === basic('alice', 'secret') ? 'ok' : { status: 407, challenge: 'Basic realm="corp \\"proxy\\""' },
    );
    const url = userOnly(proxy.url);
    const asked = [];
    const proxyAuth = basicAuth((request) => {
      const { signal, ...rest } = request;
      assert.ok(signal instanceof AbortSignal);
      asked.push({ ...rest, proxy: request.proxy.host });
      return request.passwordState === 'in-keychain' ? 'secret' : undefined;
    });
    const routes = new KeychainRoutes([url]);
    assert.equal(await via([url], { routes, proxyAuth }, tlsUrl('/basic')), 'origin saw /basic');
    assert.deepEqual(proxy.seen, [
      [1, 'CONNECT', undefined],
      [1, 'CONNECT', basic('alice', 'secret')],
    ]);
    assert.deepEqual(asked, [
      {
        proxy: new URL(url).host,
        target: `origin.test:${tlsPort}`,
        username: 'alice',
        passwordState: 'in-keychain',
        realm: 'corp "proxy"',
        forwarded: false,
      },
    ]);
  });

  bounded(`${client}: basicAuth takes a user name and password for a proxy URL with no user`, async () => {
    const proxy = await scriptedProxy((authorization) =>
      authorization === basic('bob', 'pw') ? 'ok' : { status: 407, challenge: 'Basic' },
    );
    const url = proxy.url.replace('user:pass@', '');
    const proxyAuth = basicAuth(({ username }) => (username === null ? { username: 'bob', password: 'pw' } : undefined));
    assert.equal(await via([url], { proxyAuth }, tlsUrl('/basic-user')), 'origin saw /basic-user');
  });

  bounded(`${client}: basicAuth does not answer a 407 that follows its answer`, async () => {
    const proxy = await scriptedProxy(() => ({ status: 407, challenge: 'Basic' }));
    let asked = 0;
    const proxyAuth = basicAuth(() => {
      asked += 1;
      return 'wrong';
    });
    await assert.rejects(via([userOnly(proxy.url)], { proxyAuth }, tlsUrl('/basic-wrong')), refused(407));
    assert.equal(asked, 1);
    assert.equal(proxy.seen.length, 2);
  });

  bounded(`${client}: a basicAuth lookup that finds nothing fails with the state of the password`, async () => {
    const proxy = await scriptedProxy(() => ({ status: 407, challenge: 'Basic' }));
    const url = userOnly(proxy.url);
    const proxyAuth = basicAuth(() => undefined);
    await assert.rejects(via([url], { routes: new KeychainRoutes([url]), proxyAuth }, tlsUrl('/basic-none')), (error) => {
      refused(407)(error);
      assert.match(error.message, /keychain/);
      return true;
    });
    assert.equal(proxy.seen.length, 1);
  });

  bounded(`${client}: basicAuth is not asked for a scheme other than Basic`, async () => {
    const proxy = await scriptedProxy(() => ({ status: 407, challenge: 'Negotiate' }));
    let asked = 0;
    const proxyAuth = basicAuth(() => {
      asked += 1;
      return 'secret';
    });
    await assert.rejects(via([userOnly(proxy.url)], { proxyAuth }, tlsUrl('/basic-negotiate')), refused(407));
    assert.equal(asked, 0);
  });

  bounded(`${client}: basicAuth refuses a user name Basic cannot carry`, async () => {
    const proxy = await scriptedProxy(() => ({ status: 407, challenge: 'Basic' }));
    const proxyAuth = basicAuth(() => ({ username: 'a:b', password: 'pw' }));
    await assert.rejects(via([proxy.url], { proxyAuth }, tlsUrl('/basic-colon')), /cannot contain ":"/);
    assert.equal(proxy.seen.length, 1);
  });

  bounded(`${client}: basicAuth gives up on null and refuses a pair with no password`, async () => {
    const proxy = await scriptedProxy(() => ({ status: 407, challenge: 'Basic' }));
    const gaveUp = basicAuth(() => null);
    await assert.rejects(via([proxy.url], { proxyAuth: gaveUp }, tlsUrl('/basic-null')), refused(407));
    const partial = basicAuth(() => ({ username: 'u' }));
    await assert.rejects(via([proxy.url], { proxyAuth: partial }, tlsUrl('/basic-partial')), /password string/);
    assert.equal(proxy.seen.length, 2);
  });
}

for (const [client, via, trust] of [
  ['http.Agent', viaAgent, { rejectUnauthorized: false }],
  ['fetch', viaFetch, { proxyTls: { rejectUnauthorized: false } }],
]) {
  bounded(`${client}: an https: proxy carries the tunnel when its certificate is accepted`, async () => {
    const proxy = await scriptedProxy(() => 'ok', { secure: true });
    assert.equal(await via([proxy.url], trust, tlsUrl('/tls-proxy')), 'origin saw /tls-proxy');
    assert.deepEqual(proxy.seen, [[1, 'CONNECT', 'Basic dXNlcjpwYXNz']]);
  });

  bounded(`${client}: an https: proxy whose certificate is rejected keeps the request on its step`, async () => {
    const proxy = await scriptedProxy(() => 'ok', { secure: true });
    const next = await scriptedProxy(() => 'ok');
    const options = client === 'fetch' ? {} : { rejectUnauthorized: true };
    await assert.rejects(via([proxy.url, next.url], options, tlsUrl('/tls-rejected')), (error) =>
      /self[- ]signed/i.test(`${error.code} ${error.message}`),
    );
    assert.equal(proxy.seen.length, 0);
    assert.equal(next.seen.length, 0);
  });
}

const NT_HASH = Buffer.from('a4f49c406510bdcab6824ee7c30fd852', 'hex');
const SERVER_CHALLENGE = Buffer.from('0123456789abcdef', 'hex');

function ntlmType2({ extendedSecurity = true, targetInfo = true } = {}) {
  const name = Buffer.from('DOMAIN', 'utf16le');
  const pair = Buffer.alloc(4);
  pair.writeUInt16LE(2, 0);
  pair.writeUInt16LE(name.length, 2);
  const info = targetInfo ? Buffer.concat([pair, name, Buffer.alloc(4)]) : Buffer.alloc(0);
  const flags = 0x1 | 0x200 | (extendedSecurity ? 0x80000 : 0) | (targetInfo ? 0x800000 : 0);
  const head = Buffer.alloc(48);
  head.write('NTLMSSP\0', 0, 'latin1');
  head.writeUInt32LE(2, 8);
  head.writeUInt16LE(name.length, 12);
  head.writeUInt16LE(name.length, 14);
  head.writeUInt32LE(48, 16);
  head.writeUInt32LE(flags, 20);
  SERVER_CHALLENGE.copy(head, 24);
  head.writeUInt16LE(info.length, 40);
  head.writeUInt16LE(info.length, 42);
  head.writeUInt32LE(48 + name.length, 44);
  return `NTLM ${Buffer.concat([head, name, info]).toString('base64')}`;
}

function ntlmType3Valid(authorization) {
  const message = Buffer.from(authorization.replace(/^NTLM\s+/i, ''), 'base64');
  if (message.readUInt32LE(8) !== 3) return false;
  const field = (at) => message.subarray(message.readUInt32LE(at + 4), message.readUInt32LE(at + 4) + message.readUInt16LE(at));
  const response = field(20);
  if (response.length <= 24) return false;
  const key = createHmac('md5', NT_HASH).update(Buffer.from('USERDOMAIN', 'utf16le')).digest();
  const proof = createHmac('md5', key).update(Buffer.concat([SERVER_CHALLENGE, response.subarray(16)])).digest();
  return proof.equals(response.subarray(0, 16)) && field(36).toString('utf16le') === 'User';
}

const isType = (authorization, type) =>
  /^NTLM\s+\S/i.test(authorization ?? '') &&
  Buffer.from(authorization.replace(/^NTLM\s+/i, ''), 'base64').readUInt32LE(8) === type;

const ntlm = () => ntlmAuth({ username: 'User', password: 'Password', domain: 'Domain' });

for (const [client, via] of [
  ['http.Agent', viaAgent],
  ['fetch', viaFetch],
]) {
  bounded(`${client}: the NTLM example sends its three messages on one connection`, async () => {
    const proxy = await scriptedProxy((authorization) => {
      if (isType(authorization, 1)) return { status: 407, challenge: ntlmType2() };
      if (isType(authorization, 3)) return ntlmType3Valid(authorization) ? 'ok' : { status: 407, challenge: 'NTLM' };
      return { status: 407, challenge: 'NTLM' };
    });
    assert.equal(await via([proxy.url], { proxyAuth: ntlm() }, tlsUrl('/ntlm')), 'origin saw /ntlm');
    assert.deepEqual(
      proxy.seen.map(([connection, , authorization]) => [connection, authorization.split(' ')[0]]),
      [
        [1, 'Basic'],
        [1, 'NTLM'],
        [1, 'NTLM'],
      ],
    );
  });
}

for (const [client, via] of [
  ['http.Agent', viaAgent],
  ['fetch', viaFetch],
]) {
  for (const [what, type2] of [
    ['without extended session security', ntlmType2({ extendedSecurity: false })],
    ['without target information', ntlmType2({ targetInfo: false })],
  ]) {
    bounded(`${client}: the NTLM example sends no Type 3 to a Type 2 ${what}`, async () => {
      const proxy = await scriptedProxy((authorization) =>
        isType(authorization, 1) ? { status: 407, challenge: type2 } : { status: 407, challenge: 'NTLM' },
      );
      await assert.rejects(via([proxy.url], { proxyAuth: ntlm() }, tlsUrl('/ntlm-v1')), refused(407));
      assert.ok(proxy.seen.every(([, , authorization]) => !isType(authorization, 3)));
    });
  }

  bounded(`${client}: the NTLM example gives up when the proxy closes the connection after its Type 2`, async () => {
    const proxy = await scriptedProxy((authorization) =>
      isType(authorization, 1) ? { status: 407, challenge: ntlmType2(), close: true } : { status: 407, challenge: 'NTLM' },
    );
    await assert.rejects(via([proxy.url], { proxyAuth: ntlm() }, tlsUrl('/ntlm-closed')), refused(407));
    assert.ok(proxy.seen.every(([, , authorization]) => !isType(authorization, 3)));
  });
}

function fakeKerberos() {
  const made = [];
  const kerberos = {
    GSS_MECH_OID_KRB5: 9,
    GSS_MECH_OID_SPNEGO: 6,
    async initializeClient(service, { mechOID }) {
      const client = {
        steps: [],
        contextComplete: false,
        async step(token) {
          client.steps.push(token);
          if (token === '') return 'first';
          if (token === 'challenge-2') {
            client.contextComplete = true;
            return 'last';
          }
          throw new Error(`unexpected token ${token}`);
        },
      };
      made.push({ service, mechOID, client });
      return client;
    },
  };
  return { kerberos, made };
}

for (const [client, via] of [
  ['http.Agent', viaAgent],
  ['fetch', viaFetch],
]) {
  bounded(`${client}: negotiateAuth continues one context across 407s on the same connection`, async () => {
    const proxy = await scriptedProxy((authorization) =>
      authorization === 'Negotiate last'
        ? 'ok'
        : { status: 407, challenge: authorization === 'Negotiate first' ? 'Negotiate challenge-2' : 'Negotiate' },
    );
    const { kerberos, made } = fakeKerberos();
    const url = proxy.url.replace('user:pass@', '');
    assert.equal(await via([url], { proxyAuth: negotiateAuth({ kerberos }) }, tlsUrl('/spnego-ntlm')), 'origin saw /spnego-ntlm');
    assert.deepEqual(proxy.seen, [
      [1, 'CONNECT', undefined],
      [1, 'CONNECT', 'Negotiate first'],
      [1, 'CONNECT', 'Negotiate last'],
    ]);
    assert.equal(made.length, 1);
    assert.deepEqual(made[0].client.steps, ['', 'challenge-2']);
    const spn = process.platform === 'win32' ? 'HTTP/127.0.0.1' : 'HTTP@127.0.0.1';
    assert.equal(made[0].service, spn);
    assert.equal(made[0].mechOID, 6);
  });

  bounded(`${client}: negotiateAuth does not continue a context on a new connection`, async () => {
    const proxy = await scriptedProxy((authorization) =>
      authorization === 'Negotiate first'
        ? { status: 407, challenge: 'Negotiate challenge-2', close: true }
        : { status: 407, challenge: 'Negotiate' },
    );
    const { kerberos, made } = fakeKerberos();
    const url = proxy.url.replace('user:pass@', '');
    await assert.rejects(via([url], { proxyAuth: negotiateAuth({ kerberos }) }, tlsUrl('/spnego-closed')), refused(407));
    assert.deepEqual(made[0].client.steps, ['']);
    assert.equal(proxy.seen.length, 2);
  });

  bounded(`${client}: negotiateAuth does not start over after the proxy refuses its token`, async () => {
    const proxy = await scriptedProxy(() => ({ status: 407, challenge: 'Negotiate' }));
    const { kerberos, made } = fakeKerberos();
    const url = proxy.url.replace('user:pass@', '');
    await assert.rejects(via([url], { proxyAuth: negotiateAuth({ kerberos, mechanism: 'kerberos' }) }, tlsUrl('/spnego-refused')), refused(407));
    assert.equal(made.length, 1);
    assert.equal(made[0].mechOID, 9);
    assert.equal(proxy.seen.length, 2);
  });
}

bounded('http.Agent: proxyTls trusts the proxy without touching the destination', async () => {
  const proxy = await scriptedProxy(() => 'ok', { secure: true });
  const options = { proxyTls: trustProxyOnly(proxy.cert) };
  assert.equal(await viaAgent([proxy.url], options, tlsUrl('/proxy-tls'), { ca: originCert }), 'origin saw /proxy-tls');
  assert.equal(proxy.seen.length, 1);
  await assert.rejects(viaAgent([proxy.url], options, tlsUrl('/proxy-tls-untrusted'), {}), (error) =>
    /self[- ]signed/i.test(`${error.code} ${error.message}`),
  );
});

for (const [client, via] of [
  ['http.Agent', viaAgent],
  ['fetch', viaFetch],
]) {
  bounded(`${client}: an https proxy's certificate must name the proxy`, async () => {
    const proxy = await scriptedProxy(() => 'ok', { secure: true });
    const next = await scriptedProxy(() => 'ok');
    await assert.rejects(via([proxy.url, next.url], { proxyTls: { ca: proxy.cert } }, tlsUrl('/proxy-name')), (error) =>
      /ERR_TLS_CERT_ALTNAME_INVALID/.test(`${error.code} ${error.cause?.code}`),
    );
    assert.deepEqual(proxy.seen, []);
    assert.deepEqual(next.seen, []);
  });
}

async function acceptingProxy() {
  let connections = 0;
  let close;
  const closed = new Promise((resolve) => (close = resolve));
  const server = net.createServer((socket) => {
    connections += 1;
    sockets.add(socket);
    socket.once('data', () => socket.write('HTTP/1.1 200 Connection Established\r\n\r\n'));
    socket.on('close', close);
  });
  await listen(server);
  servers.push(server);
  return { url: `http://127.0.0.1:${server.address().port}`, closed, connections: () => connections };
}

bounded('http.Agent: TLS options that tls.connect refuses fail the request and close the tunnel', async () => {
  const proxy = await acceptingProxy();
  await assert.rejects(viaAgent([proxy.url], {}, tlsUrl('/bad-tls'), { minVersion: 'foo' }), {
    code: 'ERR_TLS_INVALID_PROTOCOL_VERSION',
  });
  await proxy.closed;
});

bounded('fetch: requestTls that tls.connect refuses fails the request and closes the tunnel', async () => {
  const proxy = await acceptingProxy();
  const dispatcher = new SystemProxyDispatcher({ routes: new FixedRoutes([proxy.url]), requestTls: { minVersion: 'foo' } });
  try {
    await assert.rejects(request(tlsUrl('/bad-tls'), { dispatcher }), { code: 'ERR_TLS_INVALID_PROTOCOL_VERSION' });
    await proxy.closed;
  } finally {
    await dispatcher.destroy();
  }
});

bounded('http.Agent: a host with a line break in it is refused before any proxy', async () => {
  const proxy = await acceptingProxy();
  const agent = systemProxyAgent({ routes: new FixedRoutes([proxy.url]) });
  try {
    for (const [client, port] of [
      [http, plainPort],
      [https, tlsPort],
    ]) {
      const options = { agent, host: 'origin.test\r\nX-Injected: 1', port, path: '/', setHost: false };
      await assert.rejects(
        new Promise((resolve, reject) => client.get(options, resolve).on('error', reject)),
        { code: 'ERR_INVALID_CHAR' },
      );
    }
    assert.equal(proxy.connections(), 0);
  } finally {
    agent.destroy();
  }
});

bounded('http.Agent: a host a URL would read as another is refused before any proxy', async () => {
  const proxy = await acceptingProxy();
  const routes = new RecordingRoutes([proxy.url]);
  const agent = systemProxyAgent({ routes });
  try {
    for (const host of [
      'internal.corp#@origin.test',
      'origin.test?@x',
      'origin.test/x',
      'origin.test\\@x',
      'u@origin.test',
      ':p@origin.test',
      'origin.test:81',
      'origin.test:80',
      'origin.test#',
      'origin.test?',
      'origin.test/',
      '@origin.test',
      'a%41b.test',
      'ex[ample.test',
      'ex<ample.test',
    ]) {
      for (const [client, port] of [
        [http, plainPort],
        [https, tlsPort],
      ]) {
        await assert.rejects(
          new Promise((resolve, reject) => client.get({ agent, host, port, path: '/', setHost: false }, resolve).on('error', reject)),
          { code: 'ERR_INVALID_ARG_VALUE' },
          host,
        );
      }
    }
    assert.deepEqual(routes.urls, []);
    assert.equal(proxy.connections(), 0);
  } finally {
    agent.destroy();
  }
});

bounded('http.Agent: proxyTls wins over the agent options for the proxy', async () => {
  const proxy = await scriptedProxy(() => 'ok', { secure: true });
  const options = { rejectUnauthorized: false, proxyTls: { rejectUnauthorized: true } };
  await assert.rejects(viaAgent([proxy.url], options, tlsUrl('/proxy-tls-strict')), (error) =>
    /self[- ]signed/i.test(`${error.code} ${error.message}`),
  );
  assert.equal(proxy.seen.length, 0);
});

bounded('http.Agent: an https proxy is not offered the destination\'s certificate, name or ALPN', async () => {
  const client = selfSigned('client.test');
  let hello;
  const proxy = tls.createServer(
    { ...selfSigned('proxy.test'), requestCert: true, rejectUnauthorized: false, ALPNProtocols: ['h2', 'http/1.1'] },
    (socket) => {
      hello = { servername: socket.servername, alpn: socket.alpnProtocol, cert: Object.keys(socket.getPeerCertificate()).length > 0 };
      socket.destroy();
    },
  );
  await new Promise((resolve) => proxy.listen(0, '127.0.0.1', resolve));
  servers.push(proxy);
  const options = { ...client, servername: 'origin.test', ALPNProtocols: ['h2'], rejectUnauthorized: false };
  await assert.rejects(viaAgent([`https://127.0.0.1:${proxy.address().port}`], options, tlsUrl('/kept')));
  assert.deepEqual(hello, { servername: false, alpn: 'http/1.1', cert: false });
});

bounded('http.Agent: an https proxy is not offered a certificate inside secureContext', async () => {
  let cert;
  const proxy = tls.createServer({ ...selfSigned('proxy.test'), requestCert: true, rejectUnauthorized: false }, (socket) => {
    cert = Object.keys(socket.getPeerCertificate()).length > 0;
    socket.destroy();
  });
  await new Promise((resolve) => proxy.listen(0, '127.0.0.1', resolve));
  servers.push(proxy);
  const options = { secureContext: tls.createSecureContext(selfSigned('client.test')), rejectUnauthorized: false };
  await assert.rejects(viaAgent([`https://127.0.0.1:${proxy.address().port}`], options, tlsUrl('/kept-context')));
  assert.equal(cert, false);
});

bounded('http.Agent: proxyTls reaches the proxy of a forwarded http: request', async () => {
  const proxy = await scriptedProxy(() => 'ok', { secure: true });
  const plain = `http://origin.test:${plainPort}/proxy-tls-forward`;
  assert.equal(await viaAgent([proxy.url], { proxyTls: trustProxyOnly(proxy.cert) }, plain), 'origin saw /proxy-tls-forward');
  assert.deepEqual(proxy.seen, [[1, 'GET', 'Basic dXNlcjpwYXNz']]);
});

bounded('fetch: forwarded http: requests to different hosts share an https proxy\'s connection', async () => {
  let connections = 0;
  const proxy = https.createServer(selfSigned('proxy.test'), (req, res) => res.end(`via ${new URL(req.url).hostname}`));
  proxy.on('secureConnection', () => (connections += 1));
  await new Promise((resolve) => proxy.listen(0, '127.0.0.1', resolve));
  servers.push(proxy);
  const steps = [`https://127.0.0.1:${proxy.address().port}`];
  const options = { proxyTls: { rejectUnauthorized: false }, connections: 1 };
  const texts = await forwardedVia(steps, options, async (dispatcher) => [
    (await statusAndText(dispatcher, 'http://a.test/'))[1],
    (await statusAndText(dispatcher, 'http://b.test/'))[1],
  ]);
  assert.deepEqual(texts, ['via a.test', 'via b.test']);
  assert.equal(connections, 1);
});

bounded('fetch: proxyTls reaches the proxy of a forwarded http: request', async () => {
  const proxy = await scriptedProxy(() => 'ok', { secure: true });
  const plain = `http://origin.test:${plainPort}/proxy-tls-forward-fetch`;
  assert.equal(await viaFetch([proxy.url], { proxyTls: trustProxyOnly(proxy.cert) }, plain), 'origin saw /proxy-tls-forward-fetch');
  assert.deepEqual(proxy.seen, [[1, 'GET', 'Basic dXNlcjpwYXNz']]);
});

bounded('fetch: a forwarding step whose https: proxy never answers the handshake hands the request on', async () => {
  const silent = await silentProxy();
  const next = await scriptedProxy(() => 'ok');
  const steps = [`https://127.0.0.1:${silent.port}`, next.url];
  const plain = `http://origin.test:${plainPort}/silent-tls-fetch`;
  assert.equal(await viaFetch(steps, { connectTimeout: 200 }, plain), 'origin saw /silent-tls-fetch');
  assert.deepEqual(next.seen, [[1, 'GET', 'Basic dXNlcjpwYXNz']]);
});

class RecordingRoutes extends FixedRoutes {
  urls = [];
  async route(snapshot, url) {
    this.urls.push(url);
    return super.route(snapshot, url);
  }
}

bounded("fetch: a request's query option is in the URL its route is read for", async () => {
  const routes = new RecordingRoutes(['direct']);
  const dispatcher = new SystemProxyDispatcher({ routes });
  try {
    const url = `http://127.0.0.1:${plainPort}/search`;
    assert.equal(await (await request(url, { dispatcher, query: { q: 'a b', n: ['1', '2'] } })).body.text(), 'origin saw /search?q=a%20b&n=1&n=2');
    assert.deepEqual(routes.urls, [`${url}?q=a%20b&n=1&n=2`]);
  } finally {
    await dispatcher.close();
  }
});

for (const [name, headers] of [
  ['a Host header naming another host', { host: 'elsewhere.test' }],
  ['no Host header (setHost: false)', null],
]) {
  bounded(`http.Agent: ${name} leaves the route and the forwarded target on the request's host`, async () => {
    const proxy = await scriptedProxy(() => 'ok');
    const routes = new RecordingRoutes([proxy.url]);
    const agent = systemProxyAgent({ routes });
    try {
      const options = { agent, host: '127.0.0.1', port: plainPort, path: '/by-host', ...(headers ? { headers } : { setHost: false }) };
      const text = await new Promise((resolve, reject) =>
        http
          .get(options, (res) => {
            let body = '';
            res.on('data', (chunk) => (body += chunk));
            res.on('end', () => resolve(body));
          })
          .on('error', reject),
      );
      assert.equal(text, 'origin saw /by-host');
    } finally {
      agent.destroy();
    }
    const target = `http://127.0.0.1:${plainPort}/by-host`;
    assert.deepEqual(routes.urls, [target]);
    assert.deepEqual(proxy.targets, [[target, headers?.host]]);
  });
}

for (const path of ['//other.example/x', '/a/../b', '/\\other.example/y', '/q{1}']) {
  bounded(`http.Agent: the path ${JSON.stringify(path)} is routed and forwarded on the request's host as written`, async () => {
    const proxy = await scriptedProxy(() => 'ok');
    const routes = new RecordingRoutes([proxy.url]);
    const agent = systemProxyAgent({ routes });
    try {
      await new Promise((resolve, reject) =>
        http.get({ agent, host: '127.0.0.1', port: plainPort, path }, (res) => res.resume().on('end', resolve)).on('error', reject),
      );
    } finally {
      agent.destroy();
    }
    const target = `http://127.0.0.1:${plainPort}${path}`;
    assert.deepEqual(routes.urls, [target]);
    assert.deepEqual(proxy.targets, [[target, `127.0.0.1:${plainPort}`]]);
  });
}

bounded('http.Agent: OPTIONS * is routed and forwarded to the origin itself', async () => {
  const proxy = await scriptedProxy(() => 'ok');
  const routes = new RecordingRoutes([proxy.url]);
  const agent = systemProxyAgent({ routes });
  try {
    await new Promise((resolve, reject) =>
      http
        .request({ agent, host: '127.0.0.1', port: plainPort, path: '*', method: 'OPTIONS' }, (res) => res.resume().on('end', resolve))
        .on('error', reject)
        .end(),
    );
  } finally {
    agent.destroy();
  }
  const origin = `http://127.0.0.1:${plainPort}`;
  assert.deepEqual(routes.urls, [origin]);
  assert.deepEqual(proxy.targets, [[origin, `127.0.0.1:${plainPort}`]]);
});

bounded('fetch: a path that starts with // is routed on the request\'s host', async () => {
  const routes = new RecordingRoutes(['direct']);
  const dispatcher = new SystemProxyDispatcher({ routes });
  try {
    const response = await request(`http://127.0.0.1:${plainPort}//other.example/x`, { dispatcher });
    assert.equal(await response.body.text(), 'origin saw //other.example/x');
  } finally {
    await dispatcher.destroy();
  }
  assert.deepEqual(routes.urls, [`http://127.0.0.1:${plainPort}//other.example/x`]);
});

for (const [client, via] of [
  ['http.Agent', viaAgent],
  ['fetch', viaFetch],
]) {
  bounded(`${client}: an IPv6 destination is bracketed in CONNECT`, async () => {
    const proxy = await scriptedProxy(() => 'ok');
    assert.equal(await via([proxy.url], {}, `https://[::1]:${tlsPort}/v6-target`), 'origin saw /v6-target');
    assert.deepEqual(proxy.targets, [[`[::1]:${tlsPort}`, `[::1]:${tlsPort}`]]);
  });

  test(`${client}: a proxy at an IPv6 address carries the tunnel`, { skip: !ipv6 && 'no IPv6 loopback here', timeout: 10_000 }, async () => {
    const proxy = await scriptedProxy(() => 'ok', { host: '::1' });
    assert.match(proxy.url, /@\[::1\]:\d+$/);
    assert.equal(await via([proxy.url], {}, tlsUrl('/v6-proxy')), 'origin saw /v6-proxy');
    assert.deepEqual(proxy.seen, [[1, 'CONNECT', 'Basic dXNlcjpwYXNz']]);
  });
}

bounded('http.Agent: a bracketed IPv6 hostname is the same destination', async () => {
  const proxy = await scriptedProxy(() => 'ok');
  const request = { rejectUnauthorized: false, hostname: '[::1]' };
  assert.equal(await viaAgent([proxy.url], {}, `https://[::1]:${tlsPort}/v6-bracketed`, request), 'origin saw /v6-bracketed');
  assert.deepEqual(proxy.targets, [[`[::1]:${tlsPort}`, `[::1]:${tlsPort}`]]);
});

test('the proxy of an IPv6 step is dialled and named without its brackets', async () => {
  assert.deepEqual(proxyAddress(new URL('http://[::1]:3128')), { host: '::1', port: 3128 });
  assert.deepEqual(proxyAddress(new URL('https://[2001:db8::1]')), { host: '2001:db8::1', port: 443 });
  const { kerberos, made } = fakeKerberos();
  const session = negotiateAuth({ kerberos }).start(new URL('http://[2001:db8::1]:3128'), 'origin.test:443', { passwordState: null });
  assert.equal(await session.respond(['Negotiate'], true), 'Negotiate first');
  assert.equal(made[0].service, process.platform === 'win32' ? 'HTTP/2001:db8::1' : 'HTTP@2001:db8::1');
});

test('negotiateAuth refuses a mechanism it does not know', () => {
  assert.throws(
    () => negotiateAuth({ mechanism: 'krb5' }),
    (error) => error.code === 'ERR_INVALID_ARG_VALUE' && /krb5/.test(error.message),
  );
  for (const mechanism of [undefined, 'spnego', 'kerberos']) negotiateAuth({ mechanism });
});

test('negotiateAuth asks for the spn it is given, as a string or for each proxy', async () => {
  const proxy = new URL('http://10.0.0.8:3128');
  for (const [spn, expected] of [
    ['HTTP/proxy.corp.example', 'HTTP/proxy.corp.example'],
    [(url) => `HTTP@${url.port}.corp.example`, 'HTTP@3128.corp.example'],
  ]) {
    const { kerberos, made } = fakeKerberos();
    const session = negotiateAuth({ kerberos, spn }).start(proxy, 'origin.test:443', { passwordState: null });
    assert.equal(await session.respond(['Negotiate'], true), 'Negotiate first');
    assert.equal(made[0].service, expected);
  }
  const invalid = (error) => error.code === 'ERR_INVALID_ARG_VALUE';
  for (const spn of ['', 42, null]) assert.throws(() => negotiateAuth({ spn }), invalid);
  const auth = negotiateAuth({ spn: () => '' });
  assert.throws(() => auth.start(proxy, 'origin.test:443', { passwordState: null }), invalid);
});

bounded('fetch: a TLS handshake that stalls behind an open tunnel times out', async () => {
  const stalled = await listen(net.createServer((socket) => sockets.add(socket)));
  servers.push(stalled);
  const proxy = await scriptedProxy(() => 'ok');
  const dispatcher = new SystemProxyDispatcher({
    routes: new FixedRoutes([proxy.url]),
    connectTimeout: 300,
    requestTls: { rejectUnauthorized: false },
  });
  const started = Date.now();
  await assert.rejects(request(`https://origin.test:${stalled.address().port}/stall`, { dispatcher }), (error) =>
    [error.code, error.cause?.code].includes('ETIMEDOUT'),
  );
  assert.ok(Date.now() - started < 5_000, `took ${Date.now() - started} ms`);
  await dispatcher.close();
});

async function silentProxy(answer) {
  let close;
  let reach;
  const closed = new Promise((resolve) => (close = resolve));
  const reached = new Promise((resolve) => (reach = resolve));
  const server = await listen(
    net.createServer((socket) => {
      sockets.add(socket);
      if (answer) socket.once('data', () => socket.write(answer));
      socket.once('data', reach);
      socket.resume();
      socket.on('close', close);
    }),
  );
  servers.push(server);
  return { port: server.address().port, closed, reached };
}

for (const [what, scheme, target, answer] of [
  ['a CONNECT the proxy never answers', 'http', () => tlsUrl('/silent-connect')],
  ['a TLS handshake an https: proxy never answers', 'https', () => `http://origin.test:${plainPort}/silent-tls`],
  [
    'a TLS handshake with the destination that stalls behind an open tunnel',
    'http',
    () => tlsUrl('/silent-destination'),
    'HTTP/1.1 200 Connection Established\r\n\r\n',
  ],
]) {
  bounded(`http.Agent: ${what} is closed when the request moves on`, async () => {
    const silent = await silentProxy(answer);
    const next = await scriptedProxy(() => 'ok');
    const steps = [`${scheme}://127.0.0.1:${silent.port}`, next.url];
    assert.match(await viaAgent(steps, { connectTimeout: 200 }, target()), /^origin saw/);
    const outcome = await Promise.race([silent.closed.then(() => 'closed'), new Promise((r) => setTimeout(() => r('open'), 2_000).unref())]);
    assert.equal(outcome, 'closed');
  });
}

bounded('fetch: a proxyAuth that never answers times out with the connection', async () => {
  const proxy = await scriptedProxy(() => ({ status: 407, challenge: 'Token' }));
  const proxyAuth = { start: () => ({ respond: () => new Promise(() => {}) }) };
  const dispatcher = new SystemProxyDispatcher({
    routes: new FixedRoutes([proxy.url]),
    connectTimeout: 300,
    requestTls: { rejectUnauthorized: false },
    proxyAuth,
  });
  await assert.rejects(request(tlsUrl('/auth-hangs'), { dispatcher }), (error) =>
    [error.code, error.cause?.code].includes('ETIMEDOUT'),
  );
  await dispatcher.close();
});

bounded('fetch: a proxy that does not answer CONNECT in time hands the request on', async () => {
  const silent = await listen(net.createServer((socket) => sockets.add(socket)));
  servers.push(silent);
  const next = await scriptedProxy(() => 'ok');
  const steps = [`http://127.0.0.1:${silent.address().port}`, next.url];
  assert.equal(await viaFetch(steps, { connectTimeout: 200 }, tlsUrl('/silent')), 'origin saw /silent');
  assert.equal(next.seen.length, 1);
});

async function rawProxy(answers) {
  const state = { connections: 0 };
  let next = 0;
  const server = await listen(
    net.createServer((socket) => {
      sockets.add(socket);
      state.connections += 1;
      socket.on('data', () => next < answers.length && socket.write(answers[next++]));
      socket.on('error', () => {});
    }),
  );
  servers.push(server);
  return { url: new URL(`http://127.0.0.1:${server.address().port}`), state };
}

bounded('an https: proxy is offered HTTP/1.1 alone, whatever proxyTls offers', async () => {
  const { key, cert } = selfSigned('proxy.test');
  const protocols = [];
  const server = await listen(
    tls.createServer({ key, cert, ALPNProtocols: ['h2', 'http/1.1'] }, (socket) => {
      sockets.add(socket);
      protocols.push(socket.alpnProtocol);
      socket.on('error', () => {});
      socket.once('data', () => socket.write('HTTP/1.1 200 Connection Established\r\n\r\n'));
    }),
  );
  servers.push(server);
  const socket = await openTunnel({
    proxy: new URL(`https://127.0.0.1:${server.address().port}`),
    host: 'a.test',
    port: 443,
    proxyTls: { ca: cert, servername: 'proxy.test', ALPNProtocols: ['h2', 'http/1.1'] },
  });
  socket.destroy();
  assert.deepEqual(protocols, ['http/1.1']);
});

bounded('a refusal other than 407 fails at its head, without waiting on its body', async () => {
  const proxy = await rawProxy(['HTTP/1.1 403 Forbidden\r\nContent-Length: 100\r\n\r\nshort']);
  const started = Date.now();
  await assert.rejects(openTunnel({ proxy: proxy.url, host: 'a.test', port: 443 }), refused(403));
  assert.ok(Date.now() - started < 3_000, `took ${Date.now() - started} ms`);
});

bounded('an abort that lands as proxyAuth gives up is the outcome', async () => {
  const proxy = await rawProxy(['HTTP/1.1 407 No\r\nProxy-Authenticate: Token\r\nContent-Length: 0\r\n\r\n']);
  const controller = new AbortController();
  const reason = new Error('stopped');
  const auth = {
    start: () => ({
      respond: () => {
        controller.abort(reason);
        return undefined;
      },
    }),
  };
  await assert.rejects(openTunnel({ proxy: proxy.url, host: 'a.test', port: 443, auth, signal: controller.signal }), (error) => error === reason);
});

for (const [client, via] of [
  ['http.Agent', viaAgent],
  ['fetch', viaFetch],
]) {
  for (const [what, respond, code] of [
    ['a reset of the answered CONNECT', async () => 'Token yes', 'ECONNRESET'],
    ['proxyAuth outlasting connectTimeout', () => new Promise((resolve) => setTimeout(() => resolve('Token yes'), 1_500)), 'ETIMEDOUT'],
  ]) {
    bounded(`${client}: ${what} after a 407 does not hand the request to the next step`, async () => {
      const server = await listen(
        net.createServer((socket) => {
          sockets.add(socket);
          socket.on('error', () => {});
          socket.on('data', (chunk) => {
            if (/proxy-authorization/i.test(chunk.toString('latin1'))) socket.resetAndDestroy();
            else socket.write('HTTP/1.1 407 No\r\nProxy-Authenticate: Token\r\nContent-Length: 0\r\n\r\n');
          });
        }),
      );
      servers.push(server);
      const auth = { start: () => ({ respond }) };
      await assert.rejects(
        via([`http://127.0.0.1:${server.address().port}`, 'direct'], { proxyAuth: auth, connectTimeout: 500 }, tlsUrl('/after-407')),
        (error) => (error.code ?? error.cause?.code) === code,
      );
    });
  }
}

bounded('a 407 whose body is longer than a megabyte is not waited on, and its connection is dropped', async () => {
  const huge = 'HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Token\r\nContent-Length: 2000000\r\n\r\n';
  const proxy = await rawProxy([huge, 'HTTP/1.1 200 OK\r\n\r\n']);
  const { auth, calls } = recording(['Token again']);
  const socket = await openTunnel({ proxy: proxy.url, host: 'a.test', port: 443, auth, timeout: 3_000 });
  socket.destroy();
  assert.deepEqual(calls.at(-1), [['Token'], false]);
  assert.equal(proxy.state.connections, 2);
});

for (const [framing, head] of [
  ['a Content-Length', 'Content-Length: 100'],
  ['chunked framing', 'Transfer-Encoding: chunked'],
]) {
  bounded(`a 407 with ${framing} and no body fails at once without proxyAuth`, async () => {
    const proxy = await rawProxy([`HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic\r\n${head}\r\n\r\n`]);
    const started = Date.now();
    await assert.rejects(openTunnel({ proxy: proxy.url, host: 'a.test', port: 443 }), refused(407));
    assert.ok(Date.now() - started < 3_000, `took ${Date.now() - started} ms`);
  });
}

bounded('a complete chunked 407 body longer than a megabyte drops its connection', async () => {
  const body = 'x'.repeat(1024 * 1024 + 100);
  const chunked = `${body.length.toString(16)}\r\n${body}\r\n0\r\n\r\n`;
  const huge = `HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Token\r\nTransfer-Encoding: chunked\r\n\r\n${chunked}`;
  const proxy = await rawProxy([huge, 'HTTP/1.1 200 OK\r\n\r\n']);
  const { auth, calls } = recording(['Token again']);
  const socket = await openTunnel({ proxy: proxy.url, host: 'a.test', port: 443, auth, timeout: 5_000 });
  socket.destroy();
  assert.deepEqual(calls.at(-1), [['Token'], false]);
  assert.equal(proxy.state.connections, 2);
});

for (const [name, head, same] of [
  ['an HTTP/1.0 407 without keep-alive', 'HTTP/1.0 407 X\r\nProxy-Authenticate: Token\r\nContent-Length: 4\r\n\r\nnope', false],
  ['an HTTP/1.0 407 with Connection: keep-alive', 'HTTP/1.0 407 X\r\nProxy-Authenticate: Token\r\nConnection: keep-alive\r\nContent-Length: 4\r\n\r\nnope', true],
  ['an HTTP/1.0 407 with Proxy-Connection: keep-alive', 'HTTP/1.0 407 X\r\nProxy-Authenticate: Token\r\nProxy-Connection: Keep-Alive\r\nContent-Length: 4\r\n\r\nnope', true],
  ['a 407 with neither a length nor chunked framing', 'HTTP/1.1 407 X\r\nProxy-Authenticate: Token\r\n\r\nnope', false],
  ['a 407 with two Content-Lengths', 'HTTP/1.1 407 X\r\nProxy-Authenticate: Token\r\nContent-Length: 4\r\nContent-Length: 4\r\n\r\nnope', false],
  ['a 407 whose Content-Length is not a number', 'HTTP/1.1 407 X\r\nProxy-Authenticate: Token\r\nContent-Length: 4x\r\n\r\nnope', false],
]) {
  bounded(`${name} ${same ? 'keeps its connection' : 'gets the next CONNECT on a new connection'}`, async () => {
    const proxy = await rawProxy([head, 'HTTP/1.1 200 OK\r\n\r\n']);
    const { auth, calls } = recording(['Token again']);
    const socket = await openTunnel({ proxy: proxy.url, host: 'a.test', port: 443, auth, timeout: 3_000 });
    socket.destroy();
    assert.deepEqual(calls.at(-1), [['Token'], same]);
    assert.equal(proxy.state.connections, same ? 1 : 2);
  });
}

bounded('a 407 connection the proxy closes while respond runs gets the next CONNECT on a new one', async () => {
  let connections = 0;
  let closed;
  const firstClosed = new Promise((resolve) => (closed = resolve));
  const server = await listen(
    net.createServer((socket) => {
      sockets.add(socket);
      socket.on('error', () => {});
      if ((connections += 1) > 1) return socket.once('data', () => socket.write('HTTP/1.1 200 OK\r\n\r\n'));
      socket.once('data', () => {
        socket.write('HTTP/1.1 407 X\r\nProxy-Authenticate: Token\r\nContent-Length: 0\r\n\r\n');
        socket.end();
        socket.on('close', closed);
      });
    }),
  );
  servers.push(server);
  const sessions = [];
  const auth = {
    start() {
      return {
        async respond(challenges, sameConnection) {
          sessions.push(sameConnection);
          await firstClosed;
          await new Promise((resolve) => setTimeout(resolve, 50));
          return 'Token again';
        },
      };
    },
  };
  const proxy = new URL(`http://127.0.0.1:${server.address().port}`);
  const socket = await openTunnel({ proxy, host: 'a.test', port: 443, auth, timeout: 3_000 });
  socket.destroy();
  assert.deepEqual(sessions, [true]);
  assert.equal(connections, 2);
});

for (const close of ['destroy', 'end']) {
  bounded(`a kept 407 connection the proxy closes (${close}) on the next CONNECT sends it again on a new one`, async () => {
    let connections = 0;
    const seen = [];
    const server = await listen(
      net.createServer((socket) => {
        sockets.add(socket);
        socket.on('error', () => {});
        const connection = (connections += 1);
        let requests = 0;
        socket.on('data', (chunk) => {
          seen.push([connection, /proxy-authorization: (.*)/i.exec(String(chunk))?.[1]]);
          requests += 1;
          if (connection === 1 && requests === 1) {
            socket.write('HTTP/1.1 407 X\r\nProxy-Authenticate: Token\r\nContent-Length: 0\r\n\r\n');
          } else if (connection === 1) socket[close]();
          else socket.write('HTTP/1.1 200 OK\r\n\r\n');
        });
      }),
    );
    servers.push(server);
    const auth = { start: () => ({ respond: async () => 'Token again' }) };
    const proxy = new URL(`http://127.0.0.1:${server.address().port}`);
    const socket = await openTunnel({ proxy, host: 'a.test', port: 443, auth, timeout: 3_000 });
    socket.destroy();
    assert.deepEqual(seen, [
      [1, undefined],
      [1, 'Token again'],
      [2, 'Token again'],
    ]);
  });
}

bounded("the context's signal aborts when the tunnel times out or fails", async () => {
  const server = await listen(
    net.createServer((socket) => {
      sockets.add(socket);
      socket.on('error', () => {});
      socket.on('data', () => socket.write('HTTP/1.1 407 X\r\nProxy-Authenticate: Basic\r\nContent-Length: 0\r\n\r\n'));
    }),
  );
  servers.push(server);
  const proxy = new URL(`http://127.0.0.1:${server.address().port}`);
  const signals = [];
  const hanging = {
    start(proxy, target, { signal }) {
      signals.push(signal);
      return { respond: () => new Promise((resolve) => signal.addEventListener('abort', () => resolve(undefined))) };
    },
  };
  await assert.rejects(openTunnel({ proxy, host: 'a.test', port: 443, auth: hanging, timeout: 200 }), { code: 'ETIMEDOUT' });
  assert.equal(signals[0].reason.code, 'ETIMEDOUT');
  const giving = { start: (proxy, target, { signal }) => (signals.push(signal), { respond: async () => undefined }) };
  await assert.rejects(openTunnel({ proxy, host: 'a.test', port: 443, auth: giving, timeout: 3_000 }), refused(407));
  assert.equal(signals[1].aborted, true);
  assert.equal(signals[1].reason.statusCode, 407);
});

for (const scheme of ['Negotiate', 'NTLM']) {
bounded(`a kept connection that closes on a ${scheme} answer starts over with a new session`, async () => {
  let connections = 0;
  const seen = [];
  const server = await listen(
    net.createServer((socket) => {
      sockets.add(socket);
      socket.on('error', () => {});
      const connection = (connections += 1);
      socket.on('data', (chunk) => {
        const sent = /proxy-authorization: (.*)/i.exec(String(chunk))?.[1];
        seen.push([connection, sent]);
        if (connection === 1 && sent !== undefined) socket.destroy();
        else if (sent === undefined) {
          socket.write(`HTTP/1.1 407 X\r\nProxy-Authenticate: ${scheme}\r\nContent-Length: 0\r\n\r\n`);
        } else socket.write('HTTP/1.1 200 OK\r\n\r\n');
      });
    }),
  );
  servers.push(server);
  let started = 0;
  const auth = {
    start() {
      const session = (started += 1);
      return { respond: async (challenges, sameConnection) => `${scheme} s${session}-${sameConnection}` };
    },
  };
  const proxy = new URL(`http://127.0.0.1:${server.address().port}`);
  const socket = await openTunnel({ proxy, host: 'a.test', port: 443, auth, timeout: 3_000 });
  socket.destroy();
  assert.equal(started, 2);
  assert.deepEqual(seen, [
    [1, undefined],
    [1, `${scheme} s1-true`],
    [2, undefined],
    [2, `${scheme} s2-true`],
  ]);
});
}

for (const scheme of ['Negotiate', 'NTLM']) {
for (const close of ['destroy', 'end']) {
bounded(`a ${scheme} first answer whose kept 407 connection closes (${close}) while it is computed goes on a new connection`, async () => {
  let connections = 0;
  const seen = [];
  const server = await listen(
    net.createServer((socket) => {
      sockets.add(socket);
      socket.on('error', () => {});
      const connection = (connections += 1);
      socket.on('data', (chunk) => {
        const sent = /proxy-authorization: (.*)/i.exec(String(chunk))?.[1];
        seen.push([connection, sent]);
        if (sent === undefined) {
          socket.write(`HTTP/1.1 407 X\r\nProxy-Authenticate: ${scheme}\r\nContent-Length: 0\r\n\r\n`);
          socket[close]();
        } else socket.write('HTTP/1.1 200 OK\r\n\r\n');
      });
    }),
  );
  servers.push(server);
  let started = 0;
  const auth = {
    start() {
      const session = (started += 1);
      return {
        async respond(challenges, sameConnection) {
          await new Promise((resolve) => setTimeout(resolve, 100));
          return `${scheme} s${session}-${sameConnection}`;
        },
      };
    },
  };
  const proxy = new URL(`http://127.0.0.1:${server.address().port}`);
  const socket = await openTunnel({ proxy, host: 'a.test', port: 443, auth, timeout: 3_000 });
  socket.destroy();
  assert.equal(started, 1);
  assert.deepEqual(seen, [
    [1, undefined],
    [2, `${scheme} s1-true`],
  ]);
});
}
}

for (const closing of ['first', 'every']) {
bounded(`a kept connection that closes on the last NTLM leg (${closing} connection) starts over once`, async () => {
  let connections = 0;
  const seen = [];
  const server = await listen(
    net.createServer((socket) => {
      sockets.add(socket);
      socket.on('error', () => {});
      const connection = (connections += 1);
      socket.on('data', (chunk) => {
        const sent = /proxy-authorization: (.*)/i.exec(String(chunk))?.[1];
        seen.push([connection, sent]);
        if (sent === undefined) socket.write('HTTP/1.1 407 X\r\nProxy-Authenticate: NTLM\r\nContent-Length: 0\r\n\r\n');
        else if (sent.endsWith('type1')) socket.write('HTTP/1.1 407 X\r\nProxy-Authenticate: NTLM type2\r\nContent-Length: 0\r\n\r\n');
        else if (closing === 'every' || connection === 1) socket.destroy();
        else socket.write('HTTP/1.1 200 OK\r\n\r\n');
      });
    }),
  );
  servers.push(server);
  let started = 0;
  const auth = {
    start() {
      const session = (started += 1);
      return { respond: async ([challenge]) => `NTLM s${session}-${challenge === 'NTLM' ? 'type1' : 'type3'}` };
    },
  };
  const proxy = new URL(`http://127.0.0.1:${server.address().port}`);
  const opening = openTunnel({ proxy, host: 'a.test', port: 443, auth, timeout: 3_000 });
  if (closing === 'every') await assert.rejects(opening, { code: 'ECONNRESET' });
  else (await opening).destroy();
  assert.equal(started, 2);
  assert.deepEqual(seen, [
    [1, undefined],
    [1, 'NTLM s1-type1'],
    [1, 'NTLM s1-type3'],
    [2, undefined],
    [2, 'NTLM s2-type1'],
    [2, 'NTLM s2-type3'],
  ]);
});
}

for (const closing of ['first', 'every', 'on the bare 407']) {
bounded(`an NTLM answer goes only on the connection its token came on (closing ${closing})`, async () => {
  let connections = 0;
  const seen = [];
  const server = await listen(
    net.createServer((socket) => {
      sockets.add(socket);
      socket.on('error', () => {});
      const connection = (connections += 1);
      socket.on('data', (chunk) => {
        const sent = /proxy-authorization: (.*)/i.exec(String(chunk))?.[1];
        seen.push([connection, sent]);
        if (sent === undefined && closing === 'on the bare 407' && connection === 1) {
          socket.end('HTTP/1.1 407 X\r\nProxy-Authenticate: NTLM\r\nConnection: close\r\nContent-Length: 0\r\n\r\n');
        } else if (sent === undefined) socket.write('HTTP/1.1 407 X\r\nProxy-Authenticate: NTLM\r\nContent-Length: 0\r\n\r\n');
        else if (sent.endsWith('type1')) {
          socket.write('HTTP/1.1 407 X\r\nProxy-Authenticate: NTLM type2\r\nContent-Length: 0\r\n\r\n');
          if (closing === 'every' || (closing === 'first' && connection === 1)) setTimeout(() => socket.destroy(), 20);
        } else socket.write('HTTP/1.1 200 OK\r\n\r\n');
      });
    }),
  );
  servers.push(server);
  let started = 0;
  const auth = {
    start() {
      const session = (started += 1);
      return {
        async respond([challenge]) {
          if (challenge === 'NTLM') return `NTLM s${session}-type1`;
          await new Promise((resolve) => setTimeout(resolve, 200));
          return `NTLM s${session}-type3`;
        },
      };
    },
  };
  const proxy = new URL(`http://127.0.0.1:${server.address().port}`);
  const opening = openTunnel({ proxy, host: 'a.test', port: 443, auth, timeout: 3_000 });
  if (closing === 'on the bare 407') {
    (await opening).destroy();
    assert.equal(started, 1);
    assert.deepEqual(seen, [
      [1, undefined],
      [2, 'NTLM s1-type1'],
      [2, 'NTLM s1-type3'],
    ]);
    return;
  }
  if (closing === 'every') await assert.rejects(opening, { code: 'ECONNRESET' });
  else (await opening).destroy();
  assert.equal(started, 2);
  assert.deepEqual(seen, [
    [1, undefined],
    [1, 'NTLM s1-type1'],
    [2, undefined],
    [2, 'NTLM s2-type1'],
    ...(closing === 'every' ? [] : [[2, 'NTLM s2-type3']]),
  ]);
});
}

bounded('a CONNECT is sent again once only when connections keep closing unanswered', async () => {
  let connections = 0;
  const server = await listen(
    net.createServer((socket) => {
      sockets.add(socket);
      socket.on('error', () => {});
      const connection = (connections += 1);
      socket.once('data', () => {
        if (connection === 1) {
          socket.write('HTTP/1.1 407 X\r\nProxy-Authenticate: Token\r\nContent-Length: 0\r\n\r\n');
          socket.once('data', () => socket.destroy());
        } else socket.destroy();
      });
    }),
  );
  servers.push(server);
  const auth = { start: () => ({ respond: async () => 'Token again' }) };
  const proxy = new URL(`http://127.0.0.1:${server.address().port}`);
  await assert.rejects(openTunnel({ proxy, host: 'a.test', port: 443, auth, timeout: 3_000 }), { code: 'ECONNRESET' });
  assert.equal(connections, 2);
});

for (const [name, answer, message] of [
  ['no HTTP status line', 'HTP/1.1 200 OK\r\n\r\n', /no HTTP status line/],
  ['a header without a colon', 'HTTP/1.1 200 OK\r\nno colon here\r\n\r\n', /malformed header/],
  ['a header with an empty name', 'HTTP/1.1 200 OK\r\n: value\r\n\r\n', /malformed header/],
]) {
  bounded(`an answer to CONNECT with ${name} fails the tunnel`, async () => {
    const proxy = await rawProxy([answer]);
    await assert.rejects(openTunnel({ proxy: proxy.url, host: 'a.test', port: 443, timeout: 3_000 }), message);
  });
}

bounded('a direct step whose TLS handshake stalls hands the request on', async () => {
  const proxy = await listen(
    net.createServer((client) => {
      sockets.add(client);
      client.once('data', () => {
        const upstream = net.connect(tlsPort, '127.0.0.1', () => {
          client.write('HTTP/1.1 200 Connection Established\r\n\r\n');
          client.pipe(upstream);
          upstream.pipe(client);
        });
        sockets.add(upstream);
        upstream.on('error', () => client.destroy());
      });
      client.on('error', () => {});
    }),
  );
  servers.push(proxy);
  const steps = ['direct', `http://127.0.0.1:${proxy.address().port}`];
  for (const [via, path] of [
    [viaAgent, '/stalled-direct'],
    [viaFetch, '/stalled-direct-fetch'],
  ]) {
    const silent = await silentProxy();
    const target = `https://127.0.0.1:${silent.port}${path}`;
    assert.equal(await via(steps, { connectTimeout: 300 }, target), `origin saw ${path}`);
    const outcome = await Promise.race([silent.closed.then(() => 'closed'), new Promise((r) => setTimeout(() => r('open'), 2_000).unref())]);
    assert.equal(outcome, 'closed', via.name);
  }
});

bounded('http.Agent: an IPv6 destination with a zone id is routed without it', async () => {
  let routed;
  const read = new Promise((resolve) => (routed = resolve));
  const routes = new (class extends RecordingRoutes {
    async route(snapshot, url) {
      const route = await super.route(snapshot, url);
      routed();
      return route;
    }
  })(['direct']);
  const agent = systemProxyAgent({ routes });
  try {
    const outcome = await new Promise((resolve) => {
      const req = http
        .get({ agent, host: 'fe80::1%lo', port: 9, path: '/zone' }, (res) => res.resume().on('end', () => resolve('answered')))
        .on('error', (error) => resolve(error));
      read.then(() => setTimeout(() => req.destroy(), 50));
    });
    assert.ok(!(outcome instanceof RouteError) && !/IPv6/.test(outcome?.message ?? ''), String(outcome?.message));
  } finally {
    agent.destroy();
  }
  assert.deepEqual(routes.urls, ['http://[fe80::1]:9/zone']);
});

async function socks5Proxy(port = plainPort) {
  const credentials = [];
  const requests = [];
  const server = await listen(
    net.createServer((client) => {
      sockets.add(client);
      client.on('error', () => {});
      let buffer = Buffer.alloc(0);
      let stage = 'greeting';
      client.on('data', function onData(chunk) {
        buffer = Buffer.concat([buffer, chunk]);
        if (stage === 'greeting' && buffer.length >= 2 && buffer.length >= 2 + buffer[1]) {
          buffer = buffer.subarray(2 + buffer[1]);
          client.write(Buffer.from([5, 2]));
          stage = 'auth';
        }
        if (stage === 'auth' && buffer.length >= 2) {
          const userLength = buffer[1];
          if (buffer.length < 3 + userLength) return;
          const passwordLength = buffer[2 + userLength];
          if (buffer.length < 3 + userLength + passwordLength) return;
          credentials.push([
            buffer.subarray(2, 2 + userLength).toString(),
            buffer.subarray(3 + userLength, 3 + userLength + passwordLength).toString(),
          ]);
          buffer = buffer.subarray(3 + userLength + passwordLength);
          client.write(Buffer.from([1, 0]));
          stage = 'request';
        }
        if (stage === 'request' && buffer.length >= 5) {
          const addressLength = { 1: 4, 3: 1 + buffer[4], 4: 16 }[buffer[3]];
          if (buffer.length < 4 + addressLength + 2) return;
          client.off('data', onData);
          const address = buffer.subarray(4, 4 + addressLength);
          const host =
            buffer[3] === 1
              ? [...address].join('.')
              : buffer[3] === 3
                ? address.subarray(1).toString()
                : [...Array(8).keys()].map((i) => address.readUInt16BE(2 * i).toString(16)).join(':');
          requests.push([buffer[1], buffer[3], host, buffer.readUInt16BE(4 + addressLength)]);
          const upstream = net.connect(port, '127.0.0.1', () => {
            client.write(Buffer.from([5, 0, 0, 1, 127, 0, 0, 1, 0, 0]));
            client.pipe(upstream);
            upstream.pipe(client);
          });
          sockets.add(upstream);
          upstream.on('error', () => client.destroy());
        }
      });
    }),
  );
  servers.push(server);
  return { server, port: server.address().port, credentials, requests };
}

async function socks4Proxy(port = plainPort) {
  const requests = [];
  const server = await listen(
    net.createServer((client) => {
      sockets.add(client);
      client.on('error', () => {});
      let buffer = Buffer.alloc(0);
      client.on('data', function onData(chunk) {
        buffer = Buffer.concat([buffer, chunk]);
        const userEnd = buffer.length > 8 ? buffer.indexOf(0, 8) : -1;
        if (userEnd === -1) return;
        const address = [...buffer.subarray(4, 8)];
        let target = address.join('.');
        if (address[0] === 0 && address[1] === 0 && address[2] === 0 && address[3] !== 0) {
          const nameEnd = buffer.indexOf(0, userEnd + 1);
          if (nameEnd === -1) return;
          target = buffer.subarray(userEnd + 1, nameEnd).toString();
        }
        client.off('data', onData);
        requests.push([buffer[0], buffer.subarray(8, userEnd).toString(), target, buffer.readUInt16BE(2)]);
        const upstream = net.connect(port, '127.0.0.1', () => {
          client.write(Buffer.from([0, 0x5a, 0, 0, 0, 0, 0, 0]));
          client.pipe(upstream);
          upstream.pipe(client);
        });
        sockets.add(upstream);
        upstream.on('error', () => client.destroy());
      });
    }),
  );
  servers.push(server);
  return { port: server.address().port, requests };
}

bounded('http.Agent: a socks4 step sends the address and a socks4a step the name', async () => {
  const plainProxy = await socks4Proxy(plainPort);
  const tlsProxy = await socks4Proxy(tlsPort);
  const next = await scriptedProxy(() => 'ok');
  for (const tail of [[], [next.url]]) {
    const plain = `socks4://u@127.0.0.1:${plainProxy.port}`;
    const named = `socks4a://u@127.0.0.1:${plainProxy.port}`;
    const tls = `socks4a://u@127.0.0.1:${tlsProxy.port}`;
    assert.equal(await viaAgent([plain, ...tail], {}, `http://127.0.0.1:${plainPort}/socks4`), 'origin saw /socks4');
    assert.equal(await viaAgent([named, ...tail], {}, `http://origin.test:${plainPort}/socks4a`), 'origin saw /socks4a');
    assert.equal(await viaAgent([tls, ...tail], {}, tlsUrl('/socks4a-tls')), 'origin saw /socks4a-tls');
  }
  const twice = (requests) => [...requests, ...requests];
  assert.deepEqual(
    plainProxy.requests,
    twice([
      [4, 'u', '127.0.0.1', plainPort],
      [4, 'u', 'origin.test', plainPort],
    ]),
  );
  assert.deepEqual(tlsProxy.requests, twice([[4, 'u', 'origin.test', tlsPort]]));
  assert.deepEqual(next.seen, []);
});

bounded('http.Agent: a socks4 step sends the IPv4 address of a name', async () => {
  const proxy = await socks4Proxy(plainPort);
  const step = `socks4://127.0.0.1:${proxy.port}`;
  const lookup = (host, options, callback) =>
    options.family === 4 ? callback(null, '127.0.0.1', 4) : callback(null, '::1', 6);
  assert.equal(await viaAgent([step], { lookup }, `http://dual.test:${plainPort}/dual`), 'origin saw /dual');
  assert.deepEqual(proxy.requests, [[4, '', '127.0.0.1', plainPort]]);
});

for (const [client, via, socks, step] of [
  ['http.Agent', viaAgent, socks4Proxy, (port) => `socks4://127.0.0.1:${port}`],
  ['http.Agent (socks4a)', viaAgent, socks4Proxy, (port) => `socks4a://127.0.0.1:${port}`],
  ['fetch', viaFetch, socks5Proxy, (port) => `socks5h://u:p@127.0.0.1:${port}`],
]) {
  bounded(`${client}: a route to an IPv6 address leaves out a SOCKS step that cannot carry it`, async () => {
    const proxy = await socks();
    const next = await scriptedProxy(() => ({ status: 403 }));
    const target = `https://[::1]:${tlsPort}/v6`;
    await assert.rejects(via([step(proxy.port), next.url], {}, target));
    assert.deepEqual(
      next.targets.map(([target]) => target),
      [`[::1]:${tlsPort}`],
    );
    await assert.rejects(via([step(proxy.port)], {}, target), { code: 'ERR_PROXY_ROUTE' });
    assert.deepEqual(proxy.requests, []);
  });
}

for (const [field, credentials] of [
  ['user name', (long) => `${long}:p`],
  ['password', (long) => `u:${long}`],
]) {
  bounded(`http.Agent: a SOCKS5 ${field} over 255 bytes fails the step before it connects, and 255 goes`, async () => {
    const proxy = await socks5Proxy();
    const step = (length) => `socks5h://${credentials('x'.repeat(length))}@127.0.0.1:${proxy.port}`;
    await assert.rejects(viaAgent([step(256)], {}, `http://127.0.0.1:${plainPort}/long`), /255 bytes/);
    assert.deepEqual(proxy.requests, []);
    assert.equal(await viaAgent([step(255)], {}, `http://127.0.0.1:${plainPort}/edge`), 'origin saw /edge');
    assert.deepEqual(proxy.requests, [[1, 1, '127.0.0.1', plainPort]]);
  });
}

bounded('http.Agent: a bracketed IPv6 hostname goes to a SOCKS5 step as an address', async () => {
  const proxy = await socks5Proxy();
  const step = `socks5h://u:p@127.0.0.1:${proxy.port}`;
  assert.equal(await viaAgent([step], {}, `http://[::1]:${plainPort}/v6`, { hostname: '[::1]' }), 'origin saw /v6');
  assert.deepEqual(proxy.requests, [[1, 4, '0:0:0:0:0:0:0:1', plainPort]]);
});

bounded('http.Agent: a bracketed IPv6 hostname leaves out a socks4 step too', async () => {
  const proxy = await socks4Proxy();
  const request = { rejectUnauthorized: false, hostname: '[::1]' };
  await assert.rejects(
    viaAgent([`socks4://127.0.0.1:${proxy.port}`], {}, `https://[::1]:${tlsPort}/v6`, request),
    { code: 'ERR_PROXY_ROUTE' },
  );
  assert.deepEqual(proxy.requests, []);
});

bounded('http.Agent: a SOCKS step with port 0 is probed on 1080', async (t) => {
  let seen = 0;
  const server = net.createServer((socket) => {
    seen += 1;
    socket.destroy();
  });
  try {
    await new Promise((resolve, reject) => server.once('error', reject).listen(1080, '127.0.0.1', resolve));
  } catch (error) {
    t.skip(`port 1080 is not free: ${error.code}`);
    return;
  }
  try {
    assert.equal(await viaAgent(['socks5://127.0.0.1:0', 'direct'], {}, `http://127.0.0.1:${plainPort}/port-0`), 'origin saw /port-0');
    assert.ok(seen > 0);
  } finally {
    server.close();
  }
});

for (const [client, via] of [
  ['http.Agent', viaAgent],
  ['fetch', viaFetch],
]) {
  test(`${client}: a SOCKS proxy written as an IPv6 address is dialled at it`, { skip: !ipv6 && 'no IPv6 loopback here', timeout: 10_000 }, async () => {
    const dialled = [];
    const server = net.createServer((socket) => {
      dialled.push(socket.localAddress);
      socket.destroy();
    });
    await new Promise((resolve) => server.listen(0, '::1', resolve));
    servers.push(server);
    await assert.rejects(via([`socks5h://[::1]:${server.address().port}`], { connectTimeout: 1_000 }, `http://127.0.0.1:${plainPort}/v6-proxy`));
    assert.deepEqual(dialled, ['::1']);
  });
}

for (const [client, via, cases] of [
  [
    'http.Agent',
    viaAgent,
    () => [
      ['socks5', `http://127.0.0.1:${plainPort}/v4`, [1, 1, '127.0.0.1', plainPort]],
      ['socks5h', `http://[::1]:${plainPort}/v6`, [1, 4, '0:0:0:0:0:0:0:1', plainPort]],
    ],
  ],
  ['fetch', viaFetch, () => [['socks5', `http://origin.test:${plainPort}/name`, [1, 3, 'origin.test', plainPort]]]],
]) {
  bounded(`${client}: a SOCKS5 step sends the destination's name or address and port`, async () => {
    const plainProxy = await socks5Proxy(plainPort);
    const tlsProxy = await socks5Proxy(tlsPort);
    const next = await scriptedProxy(() => 'ok');
    const all = [
      ['socks5h', `http://origin.test:${plainPort}/name`, [1, 3, 'origin.test', plainPort]],
      ['socks5h', `http://127.0.0.1:${plainPort}/v4`, [1, 1, '127.0.0.1', plainPort]],
      ...cases(),
    ];
    for (const tail of [[], [next.url]]) {
      for (const [scheme, target] of all) {
        const step = `${scheme}://u:p@127.0.0.1:${plainProxy.port}`;
        assert.equal(await via([step, ...tail], {}, target), `origin saw ${new URL(target).pathname}`);
      }
      const tls = `socks5h://u:p@127.0.0.1:${tlsProxy.port}`;
      assert.equal(await via([tls, ...tail], {}, tlsUrl('/tls')), 'origin saw /tls');
    }
    const expected = all.map(([, , request]) => request);
    assert.deepEqual(plainProxy.requests, [...expected, ...expected]);
    assert.deepEqual(tlsProxy.requests, Array(2).fill([1, 3, 'origin.test', tlsPort]));
    assert.deepEqual(next.seen, []);
  });
}

bounded('http.Agent: a socks5:// step sends the address it looked up, not the name', async () => {
  const socks = await socks5Proxy(plainPort);
  const next = await scriptedProxy(() => 'ok');
  const asked = [];
  const lookup = (host, options, callback) => {
    asked.push(host);
    options.all ? callback(null, [{ address: '127.0.0.1', family: 4 }]) : callback(null, '127.0.0.1', 4);
  };
  for (const tail of [[], [next.url]]) {
    const step = `socks5://u:p@127.0.0.1:${socks.port}`;
    const target = `http://origin.test:${plainPort}/looked-up`;
    assert.equal(await viaAgent([step, ...tail], {}, target, { lookup }), 'origin saw /looked-up');
  }
  assert.deepEqual(socks.requests, Array(2).fill([1, 1, '127.0.0.1', plainPort]));
  assert.deepEqual(asked, ['origin.test', 'origin.test']);
  assert.deepEqual(next.seen, []);
});

bounded('http.Agent: the proxy event of a SOCKS step masks its credentials', async () => {
  const socks = await socks5Proxy(plainPort);
  const agent = systemProxyAgent({ routes: new FixedRoutes([`socks5h://alice:hunter2@127.0.0.1:${socks.port}`]) });
  try {
    const seen = await new Promise((resolve, reject) => {
      const req = http.get(`http://origin.test:${plainPort}/event`, { agent }, (res) => res.resume().on('end', () => resolve(proxy)));
      let proxy;
      req.on('proxy', (event) => (proxy = event.proxy)).on('error', reject);
    });
    assert.equal(seen, `socks5h://***:***@127.0.0.1:${socks.port}`);
  } finally {
    agent.destroy();
  }
});

bounded('http.Agent: a SOCKS connection that opens after its step timed out emits no proxy event', async () => {
  let closed;
  const proxy = await listen(
    net.createServer((client) => {
      sockets.add(client);
      client.on('error', () => {});
      closed = once(client, 'close');
      let stage = 'greeting';
      client.on('data', () => {
        if (stage === 'greeting') {
          stage = 'request';
          setTimeout(() => client.write(Buffer.from([5, 0])), 600);
        } else if (stage === 'request') {
          stage = 'open';
          client.write(Buffer.from([5, 0, 0, 1, 127, 0, 0, 1, 0, 0]));
        }
      });
    }),
  );
  servers.push(proxy);
  const steps = [`socks5h://127.0.0.1:${proxy.address().port}`, 'direct'];
  const agent = systemProxyAgent({ routes: new FixedRoutes(steps), connectTimeout: 300 });
  try {
    const events = [];
    const body = await new Promise((resolve, reject) => {
      const req = http.get(`http://127.0.0.1:${plainPort}/late-socks`, { agent }, (res) => {
        let text = '';
        res.on('data', (chunk) => (text += chunk)).on('end', () => resolve(text));
      });
      req.on('proxy', (event) => events.push(event.proxy)).on('error', reject);
    });
    assert.equal(body, 'origin saw /late-socks');
    await closed;
    assert.deepEqual(events, []);
  } finally {
    agent.destroy();
  }
});

for (const [client, via] of [
  ['http.Agent', viaAgent],
  ['fetch', viaFetch],
]) {
  bounded(`${client}: a SOCKS5 password with a malformed escape reaches the proxy as written`, async () => {
    const socks = await socks5Proxy();
    const step = `socks5h://u%zz:p%20x%zz@127.0.0.1:${socks.port}`;
    assert.equal(await via([step], {}, `http://origin.test:${plainPort}/socks`), 'origin saw /socks');
    assert.deepEqual(socks.credentials, [['u%zz', 'p x%zz']]);
  });

  bounded(`${client}: proxyTls leaves a SOCKS step's connection to its proxy plain`, async () => {
    const socks = await socks5Proxy();
    const step = `socks5h://u:p@127.0.0.1:${socks.port}`;
    const target = `http://origin.test:${plainPort}/socks-proxy-tls`;
    assert.equal(await via([step], { proxyTls: {} }, target), 'origin saw /socks-proxy-tls');
  });
}

bounded('http.Agent: the agent timeout leaves a slow answer through a SOCKS step to arrive', async () => {
  const slow = await listen(http.createServer((req, res) => setTimeout(() => res.end(`slow ${req.url}`), 400)));
  servers.push(slow);
  const socks = await socks5Proxy(slow.address().port);
  const agent = systemProxyAgent({ routes: new FixedRoutes([`socks5h://u:p@127.0.0.1:${socks.port}`]), timeout: 150 });
  try {
    const body = await new Promise((resolve, reject) =>
      http
        .get(`http://origin.test/socks-slow`, { agent }, (res) => {
          let text = '';
          res.on('data', (chunk) => (text += chunk));
          res.on('end', () => resolve(text));
        })
        .on('error', reject),
    );
    assert.equal(body, 'slow /socks-slow');
  } finally {
    agent.destroy();
  }
});

bounded('http.Agent: destroying a request during TLS through a SOCKS step before the last closes its connection', async () => {
  const reached = [];
  const silent = await listen(
    net.createServer((socket) => {
      sockets.add(socket);
      socket.on('error', () => {});
      reached.push(once(socket.resume(), 'close'));
    }),
  );
  servers.push(silent);
  const socks = await socks5Proxy(silent.address().port);
  const agent = systemProxyAgent({ routes: new FixedRoutes([`socks5h://u:p@127.0.0.1:${socks.port}`, 'direct']), connectTimeout: 30_000 });
  try {
    const req = https.get('https://origin.test/socks-tls-abort', { agent, rejectUnauthorized: false });
    const failed = once(req, 'error');
    while (reached.length === 0) await new Promise((resolve) => setTimeout(resolve, 10));
    req.destroy();
    await failed;
    const closed = await Promise.race([reached[0].then(() => true), new Promise((resolve) => setTimeout(resolve, 2_000, false))]);
    assert.ok(closed, 'the connection through the SOCKS proxy stays open');
  } finally {
    agent.destroy();
  }
});

bounded('a timeout while initial() runs fails the tunnel', async () => {
  const silent = await silentProxy();
  const uncaught = [];
  const record = (error) => uncaught.push(error);
  process.on('uncaughtException', record);
  try {
    const auth = { start: () => ({ initial: () => new Promise((r) => setTimeout(() => r('Token x'), 500)), respond: async () => undefined }) };
    const proxy = new URL(`http://127.0.0.1:${silent.port}`);
    await assert.rejects(openTunnel({ proxy, host: 'a.test', port: 443, auth, timeout: 200 }), { code: 'ETIMEDOUT' });
    await new Promise((r) => setTimeout(r, 400));
  } finally {
    process.off('uncaughtException', record);
  }
  assert.deepEqual(uncaught, []);
});

async function rawOrigin() {
  const requests = [];
  let received = '';
  const server = await listen(
    net.createServer((socket) => {
      sockets.add(socket);
      let raw = '';
      socket.on('data', (chunk) => {
        received += chunk.toString('latin1');
        raw += chunk.toString('latin1');
        const end = raw.indexOf('\r\n\r\n');
        if (end === -1) return;
        const head = raw.slice(0, end);
        if (/\r\ntransfer-encoding: *chunked/i.test(head)) {
          if (!raw.endsWith('\r\n0\r\n\r\n')) return;
        } else if (raw.length < end + 4 + Number(/\r\ncontent-length: *(\d+)/i.exec(head)?.[1] ?? 0)) {
          return;
        }
        requests.push(raw);
        raw = '';
        socket.end('HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok');
      });
    }),
  );
  servers.push(server);
  return { port: server.address().port, requests, received: () => received };
}

function lateRequest(agent, url, ms) {
  return new Promise((resolve, reject) => {
    const req = http.request(url, { agent, method: 'POST' }, (res) => res.resume().on('end', () => resolve(res.statusCode)));
    req.on('error', reject);
    setTimeout(() => {
      try {
        req.setHeader('x-late', '1');
        req.end('hello');
      } catch (error) {
        req.destroy(error);
      }
    }, ms);
  });
}

bounded('http.Agent: a forwarded request takes headers set after it was handed to the agent', async () => {
  const origin = await rawOrigin();
  const proxy = await listen(
    net.createServer((client) => {
      sockets.add(client);
      const upstream = net.connect(origin.port, '127.0.0.1');
      client.pipe(upstream);
      upstream.pipe(client);
    }),
  );
  servers.push(proxy);
  const agent = systemProxyAgent({ routes: new FixedRoutes([`http://127.0.0.1:${proxy.address().port}`]) });
  try {
    assert.equal(await lateRequest(agent, `http://origin.test:${origin.port}/late`, 100), 200);
  } finally {
    agent.destroy();
  }
  assert.equal(origin.requests.length, 1);
  const [head, body] = origin.requests[0].split('\r\n\r\n');
  assert.match(head, /^POST http:\/\/origin\.test:\d+\/late /);
  assert.match(head, /\r\nx-late: 1(\r\n|$)/i);
  assert.match(head, /\r\ncontent-length: 5(\r\n|$)/i);
  assert.equal(body, 'hello');
});

bounded('http.Agent: a request ended while a forwarding step failed reaches the next step without the rewrite', async () => {
  const origin = await rawOrigin();
  const silent = await silentProxy();
  const steps = [`https://user:secret@127.0.0.1:${silent.port}`, 'direct'];
  const agent = systemProxyAgent({ routes: new FixedRoutes(steps), connectTimeout: 300 });
  try {
    assert.equal(await lateRequest(agent, `http://127.0.0.1:${origin.port}/restored`, 100), 200);
  } finally {
    agent.destroy();
  }
  assert.equal(origin.requests.length, 1);
  const [head, body] = origin.requests[0].split('\r\n\r\n');
  assert.match(head, /^POST \/restored HTTP\/1\.1\r\n/);
  assert.doesNotMatch(head, /proxy-/i);
  assert.match(head, /\r\nx-late: 1(\r\n|$)/i);
  assert.match(head, /\r\ncontent-length: 5(\r\n|$)/i);
  assert.equal(body, 'hello');
});

for (const [what, early, headers] of [
  ['flushHeaders()', (req) => req.flushHeaders(), {}],
  ['an early write()', (req) => req.write('a'), {}],
  ['Expect: 100-continue', () => {}, { expect: '100-continue' }],
]) {
  for (const route of ['a forwarding step', 'the step after a failed forwarding step']) {
    bounded(`http.Agent: a request that sent its header with ${what} carries it once through ${route}`, async () => {
      const origin = await rawOrigin();
      let steps;
      if (route === 'a forwarding step') {
        const proxy = await listen(
          net.createServer((client) => {
            sockets.add(client);
            const upstream = net.connect(origin.port, '127.0.0.1');
            client.pipe(upstream);
            upstream.pipe(client);
          }),
        );
        servers.push(proxy);
        steps = [`http://u:p@127.0.0.1:${proxy.address().port}`];
      } else {
        steps = [`https://u:p@127.0.0.1:${(await silentProxy()).port}`, 'direct'];
      }
      const agent = systemProxyAgent({ routes: new FixedRoutes(steps), connectTimeout: 300 });
      try {
        const status = await new Promise((resolve, reject) => {
          const req = http.request(`http://127.0.0.1:${origin.port}/once`, { agent, method: 'POST', headers }, (res) =>
            res.resume().on('end', () => resolve(res.statusCode)),
          );
          req.on('error', reject);
          early(req);
          setTimeout(() => req.end('b'), 100);
        });
        assert.equal(status, 200);
      } finally {
        agent.destroy();
      }
      await new Promise((r) => setTimeout(r, 100));
      const received = origin.received();
      assert.equal(origin.requests.length, 1);
      assert.equal(received.match(/ HTTP\/1\.1\r\n/g).length, 1, JSON.stringify(received));
      if (route === 'a forwarding step') {
        assert.ok(received.startsWith(`POST http://127.0.0.1:${origin.port}/once HTTP/1.1\r\n`), JSON.stringify(received));
        assert.equal(received.match(/\r\nproxy-authorization: Basic dTpw\r\n/gi)?.length, 1, JSON.stringify(received));
      } else {
        assert.ok(received.startsWith('POST /once HTTP/1.1\r\n'), JSON.stringify(received));
        assert.doesNotMatch(received, /\r\nproxy-/i);
      }
    });
  }
}

for (const [what, scheme, target, set] of [
  ['a CONNECT the proxy never answers', 'http', () => tlsUrl('/last-connect'), (req) => req.setTimeout(300)],
  ['a TLS handshake an https: proxy never answers', 'https', () => `http://origin.test:${plainPort}/last-tls`, null],
]) {
  bounded(`http.Agent: the request timeout fires through ${what} on the last step`, async () => {
    const silent = await silentProxy();
    const agent = systemProxyAgent({ routes: new FixedRoutes([`${scheme}://127.0.0.1:${silent.port}`]) });
    const mine = new Error('given up');
    try {
      const outcome = await new Promise((resolve) => {
        const req = (target().startsWith('https:') ? https : http).get(target(), { agent, rejectUnauthorized: false, ...(set ? {} : { timeout: 300 }) });
        set?.(req);
        req.on('timeout', () => req.destroy(mine));
        req.on('error', resolve);
      });
      assert.equal(outcome, mine);
      const closed = await Promise.race([silent.closed.then(() => 'closed'), new Promise((r) => setTimeout(() => r('open'), 2_000).unref())]);
      assert.equal(closed, 'closed');
    } finally {
      agent.destroy();
    }
  });
}

for (const route of ['a forwarding step', 'the step after a failed forwarding step']) {
  bounded(`http.Agent: a request with its headers as an array keeps them through ${route}`, async () => {
    const origin = await rawOrigin();
    let steps;
    if (route === 'a forwarding step') {
      const proxy = await listen(
        net.createServer((client) => {
          sockets.add(client);
          const upstream = net.connect(origin.port, '127.0.0.1');
          client.pipe(upstream);
          upstream.pipe(client);
        }),
      );
      servers.push(proxy);
      steps = [`http://u:p@127.0.0.1:${proxy.address().port}`];
    } else {
      steps = [`https://x:y@127.0.0.1:${(await silentProxy()).port}`, 'direct'];
    }
    const agent = systemProxyAgent({ routes: new FixedRoutes(steps), connectTimeout: 300 });
    try {
      const status = await new Promise((resolve, reject) => {
        const req = http.request(`http://127.0.0.1:${origin.port}/array`, { agent, method: 'POST', headers: ['A', '1', 'A', '2'] }, (res) =>
          res.resume().on('end', () => resolve(res.statusCode)),
        );
        req.on('error', reject);
        setTimeout(() => req.end('hi'), 100);
      });
      assert.equal(status, 200);
    } finally {
      agent.destroy();
    }
    const [head] = origin.received().split('\r\n\r\n');
    assert.match(head, /\r\nA: 1\r\nA: 2\r\n/);
    if (route === 'a forwarding step') {
      assert.match(head, /^POST http:\/\/127\.0\.0\.1:\d+\/array /);
      assert.match(head, /\r\nProxy-Authorization: Basic dTpw(\r\n|$)/);
    } else {
      assert.match(head, /^POST \/array /);
      assert.doesNotMatch(head, /proxy-/i);
    }
  });
}

test('a stored header rewritten and put back keeps a path with $ in it', () => {
  const path = "/a$&b$1c$'d$`e$$f?q=$&";
  const req = http.request({ host: 'a.test', path, agent: { addRequest() {} } });
  req.on('error', () => {});
  req.end();
  const saved = saveRequest(req);
  rewriteHeader(req, () => {
    req.path = `http://a.test${path}`;
  });
  assert.ok(req.outputData[0].data.startsWith(`GET http://a.test${path} HTTP/1.1\r\n`), req.outputData[0].data);
  restoreRequest(req, saved);
  assert.ok(req.outputData[0].data.startsWith(`GET ${path} HTTP/1.1\r\n`), req.outputData[0].data);
  req.destroy();
});

bounded('fetch: destroy() closes a CONNECT still waiting on the proxy', async () => {
  const silent = await silentProxy();
  const dispatcher = new SystemProxyDispatcher({ routes: new FixedRoutes([`http://127.0.0.1:${silent.port}`]), connectTimeout: 5_000 });
  const pending = request(tlsUrl('/destroyed'), { dispatcher });
  pending.catch(() => {});
  await silent.reached;
  await dispatcher.destroy();
  await assert.rejects(pending);
  const closed = await Promise.race([silent.closed.then(() => 'closed'), new Promise((r) => setTimeout(() => r('open'), 1_000).unref())]);
  assert.equal(closed, 'closed');
});

test('the installed undici has the Socks5ProxyAgent method a SOCKS step relies on', () => {
  assert.equal(typeof Socks5ProxyAgent.prototype.createSocks5Connection, 'function');
});

bounded('fetch: a SOCKS step on an undici without createSocks5Connection fails without reaching the proxy', async () => {
  const socks = await socks5Proxy();
  const reached = [];
  socks.server.on('connection', (socket) => reached.push(socket));
  const original = Socks5ProxyAgent.prototype.createSocks5Connection;
  delete Socks5ProxyAgent.prototype.createSocks5Connection;
  const dispatcher = new SystemProxyDispatcher({ routes: new FixedRoutes([`socks5h://u:p@127.0.0.1:${socks.port}`, 'direct']) });
  try {
    const error = await request(plainUrl('/unsupported'), { dispatcher }).then(() => null, (e) => e);
    assert.equal((error?.cause ?? error)?.code, 'ERR_UNDICI_UNSUPPORTED');
    assert.equal(reached.length, 0);
  } finally {
    Socks5ProxyAgent.prototype.createSocks5Connection = original;
    await dispatcher.destroy();
  }
});

bounded('fetch: destroy() closes a TLS handshake still waiting behind a SOCKS step', async () => {
  const silent = await silentProxy();
  const socks = await socks5Proxy(silent.port);
  const dispatcher = new SystemProxyDispatcher({ routes: new FixedRoutes([`socks5h://u:p@127.0.0.1:${socks.port}`]), connectTimeout: 5_000 });
  const pending = request(tlsUrl('/destroyed'), { dispatcher });
  pending.catch(() => {});
  await silent.reached;
  await dispatcher.destroy();
  await assert.rejects(pending);
  const closed = await Promise.race([silent.closed.then(() => 'closed'), new Promise((r) => setTimeout(() => r('open'), 1_000).unref())]);
  assert.equal(closed, 'closed');
});

bounded('http.Agent: a 407 to a forwarded http: request comes back as the response', async () => {
  const proxy = await rawProxy([
    'HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic\r\nContent-Length: 0\r\n\r\n',
  ]);
  const started = [];
  const proxyAuth = { start: () => (started.push(1), { respond: async () => undefined }) };
  const agent = systemProxyAgent({ routes: new FixedRoutes([proxy.url.href]), proxyAuth });
  try {
    const status = await new Promise((resolve, reject) =>
      http.get(`http://origin.test:${plainPort}/forwarded-407`, { agent }, (res) => res.resume().on('end', () => resolve(res.statusCode))).on('error', reject),
    );
    assert.equal(status, 407);
  } finally {
    agent.destroy();
  }
  assert.deepEqual(started, []);
});

async function forwardingProxy(accepted, challenge = 'Token') {
  const seen = [];
  const server = await listen(
    http.createServer(async (req, res) => {
      let body = '';
      for await (const chunk of req) body += chunk;
      const authorization = req.headers['proxy-authorization'];
      seen.push([req.method, req.url, authorization, body]);
      if (authorization !== accepted) {
        res.writeHead(407, { 'proxy-authenticate': challenge }).end('denied');
        return;
      }
      res.setHeader('x-from', 'proxy').end(`proxy passed ${req.method} ${new URL(req.url).pathname} ${body}`);
    }),
  );
  servers.push(server);
  return { url: `http://user:pass@127.0.0.1:${server.address().port}`, seen, server };
}

const plainUrl = (path) => `http://origin.test:${plainPort}${path}`;

async function forwardedVia(steps, options, send) {
  const dispatcher = new SystemProxyDispatcher({ routes: new FixedRoutes(steps), ...options });
  try {
    return await send(dispatcher);
  } finally {
    await dispatcher.destroy();
  }
}

const statusAndText = async (dispatcher, url, init = {}) => {
  const response = await request(url, { dispatcher, ...init });
  return [response.statusCode, await response.body.text()];
};

for (const [name, headers] of [
  ['an undefined host', { host: undefined }],
  ['an undefined host in an array', ['host', undefined]],
  ['no host', {}],
]) {
  bounded(`fetch: a forwarded request with ${name} carries the origin's Host`, async () => {
    const seen = [];
    const server = await listen(http.createServer((req, res) => (seen.push(req.headers.host), res.end())));
    servers.push(server);
    await forwardedVia([`http://127.0.0.1:${server.address().port}`], {}, (dispatcher) =>
      statusAndText(dispatcher, plainUrl('/host'), { headers }),
    );
    assert.deepEqual(seen, [`origin.test:${plainPort}`]);
  });
}

async function countingProxy() {
  const state = { connections: 0 };
  const server = await listen(
    http.createServer((req, res) => {
      const forwarded = http.request(req.url.replace('origin.test', '127.0.0.1'), { method: req.method }, (answer) => {
        res.writeHead(answer.statusCode, answer.headers);
        answer.pipe(res);
      });
      forwarded.on('error', () => res.destroy());
      req.pipe(forwarded);
    }),
  );
  server.on('connection', (socket) => {
    sockets.add(socket);
    state.connections += 1;
  });
  servers.push(server);
  return { url: `http://127.0.0.1:${server.address().port}`, state };
}

bounded('fetch: a request of an older generation takes the pools of the newer', async () => {
  const proxy = await countingProxy();
  const routes = new FixedRoutes([proxy.url]);
  const dispatcher = new SystemProxyDispatcher({ routes, connections: 1 });
  try {
    routes.generation = 1;
    await (await request(plainUrl('/new'), { dispatcher })).body.text();
    routes.generation = 0;
    await (await request(plainUrl('/old'), { dispatcher })).body.text();
  } finally {
    await dispatcher.destroy();
  }
  assert.equal(proxy.state.connections, 1);
});

for (const [kind, steps] of [
  ['a tunnel', async () => [(await scriptedProxy(() => 'ok')).url]],
  ['a SOCKS step', async (port) => [`socks5://u:p@127.0.0.1:${(await socks5Proxy(port)).port}`]],
  ['a direct step before another', async () => ['direct', 'direct']],
]) {
  bounded(`http.Agent: a second connection through ${kind} resumes the TLS session`, async () => {
    const origin = await listen(https.createServer({ ...selfSigned('origin.test'), maxVersion: 'TLSv1.2' }, (req, res) => res.end('ok')));
    servers.push(origin);
    const agent = systemProxyAgent({ routes: new FixedRoutes(await steps(origin.address().port)), keepAlive: false });
    try {
      const reused = [];
      for (const path of ['/first', '/second']) {
        await new Promise((resolve, reject) => {
          https
            .get(`https://127.0.0.1:${origin.address().port}${path}`, { agent, rejectUnauthorized: false }, (res) => {
              reused.push(res.socket.isSessionReused());
              res.resume().on('end', resolve);
            })
            .on('error', reject);
        });
      }
      assert.deepEqual(reused, [false, true]);
    } finally {
      agent.destroy();
    }
  });
}

for (const [kind, extra] of [
  ['no options', {}],
  ['a localAddress', { localAddress: '127.0.0.1' }],
]) {
  bounded(`http.Agent: sockets keeps no empty entry once a request has its socket, with ${kind}`, async () => {
    const agent = systemProxyAgent({ routes: new FixedRoutes(['direct']), ...extra });
    try {
      for (const path of ['/entry-a', '/entry-b']) {
        await new Promise((resolve, reject) => {
          http.get(plainUrl(path).replace('origin.test', '127.0.0.1'), { agent }, (res) => res.resume().on('end', resolve)).on('error', reject);
        });
      }
      assert.deepEqual(Object.keys(agent.sockets), []);
    } finally {
      agent.destroy();
    }
  });
}

bounded('http.Agent: a request of an older generation takes the pools of the newer', async () => {
  const proxy = await countingProxy();
  const routes = new FixedRoutes([proxy.url]);
  const agent = systemProxyAgent({ routes, keepAlive: true });
  const get = (url) =>
    new Promise((resolve, reject) => {
      http.get(url, { agent }, (res) => res.resume().on('end', resolve)).on('error', reject);
    });
  try {
    routes.generation = 1;
    await get(plainUrl('/new'));
    routes.generation = 0;
    await get(plainUrl('/old'));
  } finally {
    agent.destroy();
  }
  assert.equal(proxy.state.connections, 1);
});

bounded('fetch: proxyAuth answers 407s to a forwarded http: request, and the request goes again', async () => {
  const proxy = await forwardingProxy('Token second');
  const { auth, calls } = recording(['Token first', 'Token second']);
  const result = await forwardedVia([proxy.url], { proxyAuth: auth, answerForwarded407: true }, (dispatcher) =>
    statusAndText(dispatcher, plainUrl('/answered'), { method: 'POST', body: 'payload' }),
  );
  assert.deepEqual(result, [200, 'proxy passed POST /answered payload']);
  assert.deepEqual(proxy.seen, [
    ['POST', plainUrl('/answered'), basic('user', 'pass'), 'payload'],
    ['POST', plainUrl('/answered'), 'Token first', 'payload'],
    ['POST', plainUrl('/answered'), 'Token second', 'payload'],
  ]);
  assert.deepEqual(calls, [
    ['start', '127.0.0.1', `origin.test:${plainPort}`],
    [['Token'], false],
    [['Token'], false],
  ]);
});

bounded('fetch: with answerForwarded407, a pause as the request starts holds the response body', async () => {
  const proxy = await forwardingProxy('Token yes');
  await forwardedVia([proxy.url], { proxyAuth: recording(['Token yes']).auth, answerForwarded407: true }, async (dispatcher) => {
    const events = [];
    let controller;
    const ended = new Promise((resolve, reject) => {
      dispatcher.dispatch(
        { origin: new URL(plainUrl('/')).origin, path: '/paused', method: 'GET' },
        {
          onRequestStart(given) {
            controller = given;
            given.pause();
          },
          onResponseStart: (_, status) => void events.push(status),
          onResponseData: () => void events.push('data'),
          onResponseEnd: resolve,
          onResponseError: (_, error) => reject(error),
        },
      );
    });
    await new Promise((resolve) => setTimeout(resolve, 300));
    assert.deepEqual(events, [200]);
    assert.equal(controller.paused, true);
    controller.resume();
    await ended;
    assert.deepEqual(events, [200, 'data']);
  });
});

bounded('fetch: with answerForwarded407, an abort as an upgrade arrives reaches the handler', async () => {
  const proxy = await forwardingProxy('Token yes');
  proxy.server.on('upgrade', (req, socket) =>
    socket.end(
      req.headers['proxy-authorization'] === 'Token yes'
        ? 'HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: h2c\r\n\r\n'
        : 'HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Token\r\nContent-Length: 0\r\n\r\n',
    ),
  );
  const reason = new Error('not this upgrade');
  const error = await forwardedVia([proxy.url], { proxyAuth: recording(['Token yes']).auth, answerForwarded407: true }, (dispatcher) =>
    new Promise((resolve) =>
      dispatcher.dispatch(
        { origin: plainUrl(''), path: '/upgrade', method: 'GET', upgrade: 'h2c' },
        {
          onRequestStart: () => {},
          onRequestUpgrade: (controller, statusCode, headers, socket) => {
            socket.destroy();
            controller.abort(reason);
          },
          onResponseError: (_, error) => resolve(error),
        },
      ),
    ),
  );
  assert.equal(error, reason);
});

bounded('fetch: a file body that is not there fails the request while the route is read', async () => {
  class SlowRoutes extends FixedRoutes {
    async resolve(...args) {
      await new Promise((resolve) => setTimeout(resolve, 100));
      return super.resolve(...args);
    }
  }
  const uncaught = [];
  const record = (error) => void uncaught.push(error);
  process.on('uncaughtException', record);
  const dispatcher = new SystemProxyDispatcher({ routes: new SlowRoutes(['direct']) });
  try {
    const body = createReadStream(join(tmpdir(), `missing-${process.pid}-${Date.now()}`));
    await assert.rejects(request(`http://127.0.0.1:${plainPort}/missing`, { dispatcher, method: 'POST', body }), { code: 'ENOENT' });
    assert.deepEqual(uncaught, []);
  } finally {
    process.off('uncaughtException', record);
    await dispatcher.destroy();
  }
});

bounded('fetch: a body that fails while a step connects does not go to the next step', async () => {
  const proxy = await listen(net.createServer((client) => {
    sockets.add(client);
    client.on('error', () => {});
    setTimeout(() => client.destroy(), 150);
  }));
  servers.push(proxy);
  const reason = new Error('the body failed');
  const body = new Readable({ read() {} });
  setTimeout(() => body.destroy(reason), 30);
  const connections = [];
  const origin = await listen(https.createServer(selfSigned('origin.test')));
  servers.push(origin);
  origin.on('connection', (socket) => {
    sockets.add(socket);
    connections.push(socket);
  });
  const dispatcher = new SystemProxyDispatcher({
    routes: new FixedRoutes([`http://127.0.0.1:${proxy.address().port}`, 'direct']),
    requestTls: { rejectUnauthorized: false },
  });
  try {
    const error = await new Promise((resolve) =>
      dispatcher.dispatch(
        { origin: `https://127.0.0.1:${origin.address().port}`, path: '/', method: 'POST', body },
        {
          onRequestStart: () => {},
          onResponseStart: () => resolve('response'),
          onResponseData: () => {},
          onResponseEnd: () => {},
          onResponseError: (_, error) => resolve(error),
        },
      ),
    );
    assert.ok(error === reason || error.code === 'ECONNRESET', String(error));
    assert.equal(connections.length, 0);
  } finally {
    await dispatcher.destroy();
  }
});

bounded('fetch: request() with upgrade is refused as undici refuses it', async () => {
  const origin = await listen(http.createServer());
  servers.push(origin);
  origin.on('upgrade', (req, socket) => {
    sockets.add(socket);
    socket.write('HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: x\r\n\r\n');
  });
  const dispatcher = new SystemProxyDispatcher({ routes: new FixedRoutes(['direct']) });
  try {
    await assert.rejects(request(`http://127.0.0.1:${origin.address().port}/`, { dispatcher, upgrade: 'x' }), {
      code: 'UND_ERR_INVALID_ARG',
      message: 'invalid onRequestUpgrade method',
    });
    assert.throws(() => dispatcher.dispatch({ origin: plainUrl(''), path: '/', method: 'GET' }, { onRequestStart: () => {} }), {
      message: 'invalid onResponseError method',
    });
  } finally {
    await dispatcher.destroy();
  }
});

bounded('fetch: with answerForwarded407, an abort with no reason fails with RequestAbortedError', async () => {
  const proxy = await forwardingProxy('Token yes');
  const outcome = await forwardedVia([proxy.url], { proxyAuth: recording(['Token yes']).auth, answerForwarded407: true }, (dispatcher) =>
    new Promise((resolve) =>
      dispatcher.dispatch(
        { origin: new URL(plainUrl('/')).origin, path: '/aborted', method: 'GET' },
        {
          onRequestStart: (controller) => {
            controller.abort();
            controller.abort(new Error('a second abort'));
          },
          onResponseStart: () => resolve('response'),
          onResponseData: () => {},
          onResponseEnd: () => {},
          onResponseError: (_, error) => resolve(error),
        },
      ),
    ),
  );
  assert.equal(outcome?.code, 'UND_ERR_ABORTED');
});

for (const how of ['throws', 'aborts']) {
  bounded(`fetch: a handler that ${how} as an upgrade through a tunnel arrives has the error`, async () => {
    const origin = await listen(https.createServer(selfSigned('origin.test')));
    servers.push(origin);
    origin.on('upgrade', (req, socket) => {
      sockets.add(socket);
      socket.write('HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: x\r\n\r\n');
    });
    const proxy = await scriptedProxy(() => 'ok');
    const reason = new Error(`the handler ${how}`);
    const uncaught = [];
    const record = (error) => void uncaught.push(error);
    process.on('uncaughtException', record);
    const dispatcher = new SystemProxyDispatcher({ routes: new FixedRoutes([proxy.url]), requestTls: { rejectUnauthorized: false } });
    try {
      const error = await new Promise((resolve) =>
        dispatcher.dispatch(
          { origin: `https://origin.test:${origin.address().port}`, path: '/', method: 'GET', upgrade: 'x' },
          {
            onRequestStart: () => {},
            onRequestUpgrade: (controller) => {
              if (how === 'throws') throw reason;
              controller.abort(reason);
            },
            onResponseError: (_, error) => resolve(error),
          },
        ),
      );
      assert.equal(error, reason);
      await new Promise((resolve) => setTimeout(resolve, 100));
      assert.deepEqual(uncaught, []);
    } finally {
      process.off('uncaughtException', record);
      await dispatcher.destroy();
    }
  });
}

bounded('fetch: answerForwarded407 sends a bytes body again, and leaves a stream body\'s 407 as the response', async () => {
  const proxy = await forwardingProxy('Token yes');
  const bytes = recording(['Token yes']);
  const answered = await forwardedVia([proxy.url], { proxyAuth: bytes.auth, answerForwarded407: true }, (dispatcher) =>
    statusAndText(dispatcher, plainUrl('/bytes'), { method: 'POST', body: Buffer.from('payload') }),
  );
  assert.deepEqual(answered, [200, 'proxy passed POST /bytes payload']);
  assert.equal(bytes.calls.length, 2);
  const stream = recording(['Token yes']);
  const left = await forwardedVia([proxy.url], { proxyAuth: stream.auth, answerForwarded407: true }, (dispatcher) =>
    statusAndText(dispatcher, plainUrl('/stream'), { method: 'POST', body: Readable.from([Buffer.from('payload')]) }),
  );
  assert.equal(left[0], 407);
  assert.deepEqual(stream.calls, []);
  assert.deepEqual(proxy.seen.map(([, url, , body]) => [new URL(url).pathname, body]), [
    ['/bytes', 'payload'],
    ['/bytes', 'payload'],
    ['/stream', 'payload'],
  ]);
});

bounded('fetch: answerForwarded407 sends an ArrayBuffer body again', async () => {
  const proxy = await forwardingProxy('Token yes');
  const { auth, calls } = recording(['Token yes']);
  const answered = await forwardedVia([proxy.url], { proxyAuth: auth, answerForwarded407: true }, (dispatcher) =>
    statusAndText(dispatcher, plainUrl('/array-buffer'), { method: 'POST', body: new TextEncoder().encode('payload').buffer }),
  );
  assert.deepEqual(answered, [200, 'proxy passed POST /array-buffer payload']);
  assert.equal(calls.length, 2);
});

for (const [ending, answers] of [['an answered response', ['Token yes']], ['a 407 given up on', [undefined]]]) {
  bounded(`fetch: with answerForwarded407, a handler that throws as ${ending} ends has the error`, async () => {
    const proxy = await forwardingProxy('Token yes');
    const thrown = new Error('thrown at the end');
    const error = await forwardedVia([proxy.url], { proxyAuth: recording(answers).auth, answerForwarded407: true }, (dispatcher) =>
      new Promise((resolve) => {
        const { origin, pathname } = new URL(plainUrl('/throw-at-end'));
        dispatcher.dispatch(
          { origin, path: pathname, method: 'GET' },
          {
            onRequestStart() {},
            onResponseStart() {},
            onResponseData() {},
            onResponseEnd() {
              throw thrown;
            },
            onResponseError: (_, error) => resolve(error),
          },
        );
      }),
    );
    assert.equal(error, thrown);
  });
}

bounded('fetch: with answerForwarded407, a forwarding step that cannot connect hands the request to the next', async () => {
  const proxy = await forwardingProxy('Token yes');
  const { auth } = recording(['Token yes']);
  const result = await forwardedVia(['http://127.0.0.1:1', proxy.url], { proxyAuth: auth, answerForwarded407: true }, (dispatcher) =>
    statusAndText(dispatcher, plainUrl('/next'), { method: 'POST', body: 'payload' }),
  );
  assert.deepEqual(result, [200, 'proxy passed POST /next payload']);
});

bounded('fetch: with answerForwarded407, an abort while the next step connects fails the request at once', async () => {
  let connected;
  const reached = new Promise((resolve) => (connected = resolve));
  const silent = await listen(
    net.createServer((socket) => {
      sockets.add(socket);
      connected();
    }),
  );
  servers.push(silent);
  const { auth } = recording(['Token yes']);
  const steps = ['http://127.0.0.1:1', `socks5://127.0.0.1:${silent.address().port}`];
  const controller = new AbortController();
  const reason = new Error('stop');
  const started = Date.now();
  const error = await forwardedVia(steps, { proxyAuth: auth, answerForwarded407: true, connectTimeout: 5_000 }, (dispatcher) => {
    const sent = request(plainUrl('/between'), { dispatcher, method: 'POST', body: 'payload', signal: controller.signal });
    reached.then(() => controller.abort(reason));
    return sent.then(() => assert.fail('the request went through'), (error) => error);
  });
  assert.equal(error, reason);
  assert.ok(Date.now() - started < 2_500, `failed after ${Date.now() - started} ms`);
});

bounded("fetch: undici's clients see the headers of an answered forwarded response, and of a 407 given up on", async () => {
  const proxy = await forwardingProxy('Token yes');
  await forwardedVia([proxy.url], { proxyAuth: recording(['Token yes']).auth, answerForwarded407: true }, async (dispatcher) => {
    const response = await undiciFetch(plainUrl('/headers'), { dispatcher });
    assert.equal(response.headers.get('x-from'), 'proxy');
    assert.equal(await response.text(), 'proxy passed GET /headers ');
  });
  await forwardedVia([proxy.url], { proxyAuth: recording([undefined]).auth, answerForwarded407: true }, async (dispatcher) => {
    const response = await request(plainUrl('/given-up'), { dispatcher, responseHeaders: 'raw' });
    assert.equal(response.statusCode, 407);
    const raw = response.headers.map(String);
    assert.equal(raw[raw.findIndex((name, i) => i % 2 === 0 && name.toLowerCase() === 'proxy-authenticate') + 1], 'Token');
    assert.equal(await response.body.text(), 'denied');
  });
});

bounded('fetch: a forwarded request aborted as it starts does not ask proxyAuth', async () => {
  const proxy = await forwardingProxy('Token yes');
  const { auth, calls } = recording(['Token yes']);
  const errors = [];
  await forwardedVia([proxy.url], { proxyAuth: auth, answerForwarded407: true }, async (dispatcher) => {
    const { origin, pathname } = new URL(plainUrl('/aborted-at-start'));
    dispatcher.dispatch(
      { origin, path: pathname, method: 'GET' },
      {
        onRequestStart(controller) {
          controller.abort(new Error('stop'));
        },
        onResponseStart() {},
        onResponseData() {},
        onResponseEnd() {},
        onResponseError(_, error) {
          errors.push(error.message);
        },
      },
    );
    await new Promise((resolve) => setTimeout(resolve, 100));
  });
  assert.deepEqual(errors, ['stop']);
  assert.deepEqual(calls, []);
  assert.equal(proxy.seen.length, 0);
});

for (const at of ['onResponseStart', 'onResponseData']) {
  bounded(`fetch: a handler that aborts in ${at} of a 407 given up on hears nothing after the error`, async () => {
    const proxy = await forwardingProxy('Token yes');
    const calls = [];
    await forwardedVia([proxy.url], { proxyAuth: recording([undefined]).auth, answerForwarded407: true }, (dispatcher) =>
      new Promise((resolve) => {
        const { origin, pathname } = new URL(plainUrl('/abort-407'));
        dispatcher.dispatch(
          { origin, path: pathname, method: 'GET' },
          {
            onRequestStart() {},
            onResponseStart(controller, statusCode) {
              calls.push(['start', statusCode]);
              if (at === 'onResponseStart') controller.abort(new Error('stop'));
            },
            onResponseData(controller) {
              calls.push(['data']);
              if (at === 'onResponseData') controller.abort(new Error('stop'));
            },
            onResponseEnd() {
              calls.push(['end']);
              resolve();
            },
            onResponseError(_, error) {
              calls.push(['error', error.message]);
              setTimeout(resolve, 50);
            },
          },
        );
      }),
    );
    const expected = at === 'onResponseStart' ? [['start', 407]] : [['start', 407], ['data']];
    assert.deepEqual(calls, [...expected, ['error', 'stop']]);
  });
}

bounded('fetch: a forwarded request carries header values as undici sends them direct', async () => {
  let seen;
  const server = await listen(
    http.createServer((req, res) => {
      seen = req.rawHeaders;
      res.end('ok');
    }),
  );
  servers.push(server);
  await forwardedVia([`http://127.0.0.1:${server.address().port}`], {}, (dispatcher) =>
    statusAndText(dispatcher, plainUrl('/values'), { headers: { 'x-empty': null, 'x-twice': ['1', '2'], 'x-absent': undefined } }),
  );
  const named = (name) => seen.filter((_, i) => i % 2 === 1 && seen[i - 1].toLowerCase() === name);
  assert.deepEqual(named('x-empty'), ['']);
  assert.deepEqual(named('x-twice'), ['1', '2']);
  assert.deepEqual(named('x-absent'), []);
});

bounded('fetch: an interim response before a forwarded 407 leaves the 407 to proxyAuth', async () => {
  const seen = [];
  const server = await listen(
    net.createServer((socket) => {
      sockets.add(socket);
      socket.on('error', () => {});
      let buffer = '';
      socket.on('data', (chunk) => {
        buffer += chunk;
        let end;
        while ((end = buffer.indexOf('\r\n\r\n')) !== -1) {
          const head = buffer.slice(0, end);
          buffer = buffer.slice(end + 4);
          const authorization = /proxy-authorization: *(.*)/i.exec(head)?.[1];
          seen.push(authorization);
          socket.write(
            authorization === 'Token yes'
              ? 'HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok'
              : 'HTTP/1.1 103 Early Hints\r\nLink: </a>\r\n\r\nHTTP/1.1 407 No\r\nProxy-Authenticate: Token\r\nContent-Length: 0\r\n\r\n',
          );
        }
      });
    }),
  );
  servers.push(server);
  const result = await forwardedVia([`http://127.0.0.1:${server.address().port}`], { proxyAuth: recording(['Token yes']).auth, answerForwarded407: true }, (dispatcher) =>
    statusAndText(dispatcher, plainUrl('/interim')),
  );
  assert.deepEqual(result, [200, 'ok']);
  assert.deepEqual(seen, [undefined, 'Token yes']);
});

bounded('fetch: basicAuth is told a forwarded request is forwarded', async () => {
  const proxy = await forwardingProxy(basic('u', 'p'), 'Basic realm="from-origin"');
  const asked = [];
  const auth = basicAuth(({ realm, forwarded }) => {
    asked.push([realm, forwarded]);
    return { username: 'u', password: 'p' };
  });
  const result = await forwardedVia([proxy.url], { proxyAuth: auth, answerForwarded407: true }, (dispatcher) => statusAndText(dispatcher, plainUrl('/told')));
  assert.equal(result[0], 200);
  assert.deepEqual(asked, [['from-origin', true]]);
});

bounded('fetch: a request waiting on proxyAuth survives a change of settings', async () => {
  const proxy = await forwardingProxy('Token yes');
  let release;
  const held = new Promise((resolve) => (release = resolve));
  let asked;
  const waited = new Promise((resolve) => (asked = resolve));
  let first = true;
  const auth = {
    start: () => ({
      respond: async () => {
        if (!first) return 'Token yes';
        first = false;
        asked();
        await held;
        return 'Token yes';
      },
    }),
  };
  const routes = new FixedRoutes([proxy.url]);
  const dispatcher = new SystemProxyDispatcher({ routes, proxyAuth: auth, answerForwarded407: true });
  try {
    const waiting = statusAndText(dispatcher, plainUrl('/waiting'), { method: 'POST', body: 'x' });
    await waited;
    routes.generation += 1;
    assert.deepEqual(await statusAndText(dispatcher, plainUrl('/later')), [200, 'proxy passed GET /later ']);
    release();
    assert.deepEqual(await waiting, [200, 'proxy passed POST /waiting x']);
  } finally {
    await dispatcher.destroy();
  }
});

for (const [what, session] of [
  ['initial()', (waiting, signal) => ({ initial: () => (waiting.push(signal), new Promise(() => {})), respond: async () => undefined })],
  ['respond()', (waiting, signal) => ({ respond: () => (waiting.push(signal), new Promise(() => {})) })],
]) {
  bounded(`fetch: an abort or destroy() ends a forwarded request whose ${what} has yet to answer`, async () => {
    const proxy = await forwardingProxy('Token yes');
    const open = new Set();
    proxy.server.on('connection', (socket) => (open.add(socket), socket.on('close', () => open.delete(socket))));
    const other = await forwardingProxy(basic('user', 'pass'));
    const waiting = [];
    let warmed = false;
    const auth = {
      start(step, _target, { signal }) {
        if (step.port === new URL(other.url).port) return { respond: async () => undefined };
        if (warmed) return session(waiting, signal);
        warmed = true;
        return { respond: async () => 'Token yes' };
      },
    };
    const routes = new FixedRoutes([proxy.url]);
    const dispatcher = new SystemProxyDispatcher({ routes, proxyAuth: auth, answerForwarded407: true });
    const moveTo = (step) => ((routes.fixed = { kind: 'steps', steps: [step] }), (routes.generation += 1));
    try {
      assert.deepEqual(await statusAndText(dispatcher, plainUrl('/warm')), [200, 'proxy passed GET /warm ']);
      assert.ok(open.size > 0);
      await assert.rejects(request(plainUrl('/aborted'), { dispatcher, signal: AbortSignal.timeout(200) }), { name: 'TimeoutError' });
      moveTo(other.url);
      assert.deepEqual(await statusAndText(dispatcher, plainUrl('/later')), [200, 'proxy passed GET /later ']);
      const deadline = Date.now() + 1_000;
      while (open.size > 0 && Date.now() < deadline) await new Promise((resolve) => setTimeout(resolve, 10));
      assert.equal(open.size, 0, 'the pool of the older settings is still open');
      moveTo(proxy.url);
      const destroyed = request(plainUrl('/destroyed'), { dispatcher });
      destroyed.catch(() => {});
      while (waiting.length < 2) await new Promise((resolve) => setTimeout(resolve, 10));
      await dispatcher.destroy();
      await assert.rejects(destroyed, { code: 'ERR_PROXY_CLOSED' });
    } finally {
      await dispatcher.destroy();
    }
    assert.equal(waiting.length, 2);
    assert.ok(waiting.every((signal) => signal.aborted));
  });
}

bounded("fetch: Node's fetch has a forwarded GET answered, and a body it streams is not", async () => {
  const proxy = await forwardingProxy('Token yes');
  const { auth, calls } = recording(['Token yes']);
  await forwardedVia([proxy.url], { proxyAuth: auth, answerForwarded407: true }, async (dispatcher) => {
    const answered = await fetch(plainUrl('/node-fetch'), { dispatcher });
    assert.deepEqual([answered.status, await answered.text()], [200, 'proxy passed GET /node-fetch ']);
    await assert.rejects(fetch(plainUrl('/node-fetch-body'), { dispatcher, method: 'POST', body: 'payload' }), {
      message: 'fetch failed',
    });
  });
  assert.deepEqual(proxy.seen.map(([, , authorization]) => authorization), [basic('user', 'pass'), 'Token yes', basic('user', 'pass')]);
  assert.equal(calls.length, 2);
});

bounded('fetch: a forwarded 407 that proxyAuth gives up on, or answers three times, is the response', async () => {
  const proxy = await forwardingProxy('never');
  const endless = recording(['Token 1', 'Token 2', 'Token 3', 'Token 4']);
  const limited = await forwardedVia([proxy.url], { proxyAuth: endless.auth, answerForwarded407: true }, (dispatcher) =>
    statusAndText(dispatcher, plainUrl('/endless')),
  );
  assert.deepEqual(limited, [407, 'denied']);
  assert.equal(proxy.seen.length, 4);
  assert.equal(endless.calls.length, 1 + 3);
  const givingUp = recording([undefined]);
  const given = await forwardedVia([proxy.url], { proxyAuth: givingUp.auth, answerForwarded407: true }, (dispatcher) =>
    statusAndText(dispatcher, plainUrl('/give-up')),
  );
  assert.deepEqual(given, [407, 'denied']);
  assert.equal(proxy.seen.length, 4 + 1);
});

bounded('fetch: a forwarded 407 whose body is longer than a megabyte is the response, unanswered', async () => {
  const body = 'x'.repeat(1024 * 1024 + 1);
  const server = await listen(http.createServer((req, res) => res.writeHead(407, { 'proxy-authenticate': 'Token' }).end(body)));
  servers.push(server);
  const { auth, calls } = recording(['Token never']);
  const result = await forwardedVia([`http://127.0.0.1:${server.address().port}`], { proxyAuth: auth, answerForwarded407: true }, (dispatcher) =>
    statusAndText(dispatcher, plainUrl('/long-407')),
  );
  assert.deepEqual([result[0], result[1].length], [407, body.length]);
  assert.equal(calls.length, 1);
});

bounded('fetch: a pause as the request starts holds the rest of a forwarded 407 longer than a megabyte', async () => {
  const head = 'x'.repeat(1024 * 1024 + 1);
  const server = await listen(
    http.createServer((req, res) => {
      res.writeHead(407, { 'proxy-authenticate': 'Token' });
      res.write(head);
      setTimeout(() => res.end('tail'), 50);
    }),
  );
  servers.push(server);
  await forwardedVia([`http://127.0.0.1:${server.address().port}`], { proxyAuth: recording(['Token never']).auth, answerForwarded407: true }, async (dispatcher) => {
    let controller;
    let size = 0;
    let finished = false;
    const ended = new Promise((resolve, reject) => {
      dispatcher.dispatch(
        { origin: new URL(plainUrl('/')).origin, path: '/long-paused', method: 'GET' },
        {
          onRequestStart(given) {
            controller = given;
            given.pause();
          },
          onResponseStart: () => {},
          onResponseData: (_, chunk) => void (size += chunk.length),
          onResponseEnd: () => resolve((finished = true)),
          onResponseError: (_, error) => reject(error),
        },
      );
    });
    await new Promise((resolve) => setTimeout(resolve, 300));
    assert.equal(finished, false);
    controller.resume();
    await ended;
    assert.equal(size, head.length + 'tail'.length);
  });
});

bounded('fetch: a forwarded 407 is the response, and proxyAuth is not started, unless answerForwarded407 is set', async () => {
  const proxy = await forwardingProxy('Token yes');
  const { auth, calls } = recording(['Token yes']);
  const result = await forwardedVia([proxy.url], { proxyAuth: auth }, (dispatcher) => statusAndText(dispatcher, plainUrl('/default-off')));
  assert.deepEqual(result, [407, 'denied']);
  assert.deepEqual(calls, []);
  assert.equal(proxy.seen.length, 1);
});

bounded('fetch: without proxyAuth a 407 to a forwarded http: request is the response', async () => {
  const proxy = await forwardingProxy('never');
  const result = await forwardedVia([proxy.url], {}, (dispatcher) => statusAndText(dispatcher, plainUrl('/no-auth')));
  assert.deepEqual(result, [407, 'denied']);
  assert.deepEqual(proxy.seen, [['GET', plainUrl('/no-auth'), basic('user', 'pass'), '']]);
});

bounded('fetch: initial() replaces the proxy URL\'s credentials on a forwarded request', async () => {
  const proxy = await forwardingProxy('Bearer early');
  const { auth } = recording([], 'Bearer early');
  const result = await forwardedVia([proxy.url], { proxyAuth: auth, answerForwarded407: true }, (dispatcher) =>
    statusAndText(dispatcher, plainUrl('/initial')),
  );
  assert.deepEqual(result, [200, 'proxy passed GET /initial ']);
  assert.deepEqual(proxy.seen.map(([, , authorization]) => authorization), ['Bearer early']);
});

bounded('fetch: an abort while proxyAuth answers a forwarded 407 ends the request and its session', async () => {
  const proxy = await forwardingProxy('never');
  let contextSignal;
  const answering = Promise.withResolvers();
  const auth = {
    start: (proxyUrl, target, context) => {
      contextSignal = context.signal;
      return {
        respond: () => {
          answering.resolve();
          return new Promise(() => {});
        },
      };
    },
  };
  const aborting = new AbortController();
  await forwardedVia([proxy.url], { proxyAuth: auth, answerForwarded407: true }, async (dispatcher) => {
    const pending = request(plainUrl('/aborted'), { dispatcher, signal: aborting.signal });
    await answering.promise;
    aborting.abort(new Error('stop'));
    await assert.rejects(pending, /stop/);
  });
  assert.equal(contextSignal.aborted, true);
  assert.equal(proxy.seen.length, 1);
});

bounded('dispatcher: a forwarded request names the origin the route was judged for, whatever its path', async () => {
  const proxy = await forwardingProxy('Bearer early');
  const origin = `http://origin.test:${plainPort}`;
  await forwardedVia([proxy.url], {}, async (dispatcher) => {
    for (const path of ['other.test/', '*']) {
      const { body } = await dispatcher.request({ origin, path, method: path === '*' ? 'OPTIONS' : 'GET' });
      await body.dump();
    }
  });
  assert.deepEqual(proxy.seen.map(([, target]) => target), [`${origin}/other.test/`, origin]);
});

test('dispatcher: a forwarded request checks an https proxy at an IPv6 address against that address', { skip: !ipv6 && 'no IPv6 loopback here', timeout: 10_000 }, async () => {
  const { key, cert } = selfSigned('proxy', { ips: ['::1'] });
  const server = https.createServer({ key, cert }, (req, res) => res.end(`proxy saw ${req.url}`));
  await new Promise((resolve) => server.listen(0, '::1', resolve));
  servers.push(server);
  const step = `https://[::1]:${server.address().port}`;
  const seen = await forwardedVia([step], { proxyTls: { ca: cert } }, (dispatcher) =>
    statusAndText(dispatcher, plainUrl('/v6-proxy')),
  );
  assert.deepEqual(seen, [200, `proxy saw ${plainUrl('/v6-proxy')}`]);
});

bounded('fetch: headersTimeout reaches a forwarded http: request', async () => {
  const sockets = new Set();
  const silent = await listen(net.createServer((socket) => sockets.add(socket)));
  try {
    const step = `http://127.0.0.1:${silent.address().port}`;
    await forwardedVia([step], { headersTimeout: 200 }, (dispatcher) =>
      assert.rejects(request(plainUrl('/silent'), { dispatcher }), { code: 'UND_ERR_HEADERS_TIMEOUT' }),
    );
  } finally {
    for (const socket of sockets) socket.destroy();
    silent.close();
  }
});

for (const [client, send] of [
  ['http.Agent', (steps) => viaAgent(steps, {}, `http://origin.test:${plainPort}/colon`)],
  ['fetch', (steps) => viaFetch(steps, {}, `http://origin.test:${plainPort}/colon`)],
]) {
  bounded(`${client}: a forwarding step whose user name decodes to a colon fails the request`, async () => {
    const proxy = await scriptedProxy(() => 'ok');
    const step = proxy.url.replace('user:pass@', 'us%3Aer:pw@');
    await assert.rejects(send([step]), TypeError);
    assert.deepEqual(proxy.seen, []);
  });
}

bounded('http.Agent: a request destroyed as its proxy connection opens throws nothing', async (t) => {
  const server = net.createServer((socket) => socket.on('error', () => {}));
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  let req;
  const setNoDelay = net.Socket.prototype.setNoDelay;
  t.mock.method(net.Socket.prototype, 'setNoDelay', function (...args) {
    if (req) {
      const opening = req;
      req = undefined;
      queueMicrotask(() => opening.destroy());
    }
    return setNoDelay.apply(this, args);
  });
  const agent = systemProxyAgent({ routes: new FixedRoutes([`http://127.0.0.1:${server.address().port}`]) });
  req = http.get(`http://origin.test:${plainPort}/destroyed`, { agent });
  await new Promise((resolve) => req.on('error', () => {}).on('close', resolve));
  await new Promise((resolve) => setTimeout(resolve, 50));
  agent.destroy();
  await new Promise((resolve) => server.close(resolve));
});

for (const [client, send] of [
  ['http.Agent', (steps) => viaAgent(steps, {}, tlsUrl('/colon-down'))],
  ['fetch', (steps) => viaFetch(steps, {}, tlsUrl('/colon-down'))],
]) {
  bounded(`${client}: a CONNECT step whose user name decodes to a colon fails while its proxy is down`, async () => {
    const closed = net.createServer();
    await new Promise((resolve) => closed.listen(0, '127.0.0.1', resolve));
    const { port: down } = closed.address();
    await new Promise((resolve) => closed.close(resolve));
    await assert.rejects(send([`http://us%3Aer:pw@127.0.0.1:${down}`, 'direct']), TypeError);
  });
}

test('the chunked reader finds the end of a body fed whole or a byte at a time', () => {
  const body = Buffer.from('5;ext=1\r\nhello\r\nA\r\n0123456789\r\n0\r\nX-Trailer: t\r\n\r\nnext');
  const end = body.length - 'next'.length;
  assert.equal(chunkedReader()(body), end);
  const read = chunkedReader();
  for (let i = 0; i < body.length; i += 1) {
    const found = read(body.subarray(i, i + 1));
    if (found !== null) {
      assert.equal(i + found, end);
      return;
    }
  }
  assert.fail('the end was not found');
});

test('the chunked reader refuses what is not chunked framing', () => {
  for (const text of ['zz\r\n', '5\r\nhelloXY', '5\nhello\r\n', '0\r\nX: t\n', `${'1'.repeat(5000)}`]) {
    assert.equal(chunkedReader()(Buffer.from(text)), -1, JSON.stringify(text.slice(0, 20)));
  }
});

test('the chunked reader takes a body of many small pieces in linear time', () => {
  const read = chunkedReader();
  const piece = Buffer.from('1\r\nx\r\n');
  const started = performance.now();
  for (let i = 0; i < 170_000; i += 1) assert.equal(read(piece), null);
  assert.equal(read(Buffer.from('0\r\n\r\n')), 5);
  assert.ok(performance.now() - started < 2_000, `${performance.now() - started} ms`);
});

bounded('a 1xx answer before the 200 opens the tunnel', async () => {
  const proxy = await rawProxy(['HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 Connection Established\r\n\r\nearly']);
  const socket = await openTunnel({ proxy: proxy.url, host: 'a.test', port: 443, timeout: 3_000 });
  socket.resume();
  const [early] = await once(socket, 'data');
  assert.equal(early.toString(), 'early');
  socket.destroy();
});

bounded('interim answers past the head limit fail the tunnel without a timeout', async () => {
  const interim = `HTTP/1.1 102 Processing\r\nX-Pad: ${'x'.repeat(1000)}\r\n\r\n`;
  const proxy = await rawProxy([interim.repeat(70)]);
  await assert.rejects(openTunnel({ proxy: proxy.url, host: 'a.test', port: 443 }), /interim answers too long/);
});

test('negotiateAuth steps with the token alone when the challenge carries a parameter', async () => {
  const { kerberos, made } = fakeKerberos();
  const session = negotiateAuth({ kerberos }).start(new URL('http://proxy.test:8080'), 'a.test:443', { passwordState: null });
  assert.equal(await session.respond(['Negotiate'], true), 'Negotiate first');
  assert.equal(await session.respond(['Negotiate challenge-2, realm=x'], true), 'Negotiate last');
  assert.deepEqual(made[0].client.steps, ['', 'challenge-2']);
});

test('negotiateAuth answers only the challenges its own context can take', async () => {
  const start = (kerberos) =>
    negotiateAuth({ kerberos }).start(new URL('http://proxy.test:8080'), 'a.test:443', { passwordState: null });
  let { kerberos, made } = fakeKerberos();
  assert.equal(await start(kerberos).respond(['Basic realm="x"'], true), undefined);
  assert.equal(made.length, 0);
  ({ kerberos, made } = fakeKerberos());
  assert.equal(await start(kerberos).respond(['Negotiate challenge-2'], true), undefined);
  assert.equal(made.length, 0);
  ({ kerberos, made } = fakeKerberos());
  let session = start(kerberos);
  assert.equal(await session.respond(['Negotiate'], true), 'Negotiate first');
  assert.equal(await session.respond(['Negotiate realm=x'], true), undefined);
  assert.deepEqual(made[0].client.steps, ['']);
  ({ kerberos, made } = fakeKerberos());
  session = start(kerberos);
  assert.equal(await session.respond(['Negotiate'], true), 'Negotiate first');
  assert.equal(await session.respond(['Negotiate challenge-2'], true), 'Negotiate last');
  assert.equal(await session.respond(['Negotiate challenge-3'], true), undefined);
  assert.deepEqual(made[0].client.steps, ['', 'challenge-2']);
});

test('negotiateAuth gives up where its context has no token to send', async () => {
  const kerberos = { GSS_MECH_OID_KRB5: 9, GSS_MECH_OID_SPNEGO: 6, initializeClient: async () => ({ step: async () => '' }) };
  const session = negotiateAuth({ kerberos }).start(new URL('http://proxy.test:8080'), 'a.test:443', { passwordState: null });
  assert.equal(await session.respond(['Negotiate'], true), undefined);
});

const noCredentials = async () => {
  throw new Error('no credentials');
};
const thrownText = async () => {
  throw 'no credentials';
};
for (const [where, initializeClient] of [
  ['initializeClient', noCredentials],
  ['step', async () => ({ step: noCredentials })],
  ['step with a string', async () => ({ step: thrownText })],
]) {
  test(`negotiateAuth names the principal when ${where} fails`, async () => {
    const kerberos = { GSS_MECH_OID_KRB5: 9, GSS_MECH_OID_SPNEGO: 6, initializeClient };
    const session = negotiateAuth({ kerberos }).start(new URL('http://proxy.test:8080'), 'a.test:443', { passwordState: null });
    const spn = process.platform === 'win32' ? 'HTTP/proxy.test' : 'HTTP@proxy.test';
    await assert.rejects(session.respond(['Negotiate'], true), (error) => {
      assert.equal(error.message, `Negotiate as ${spn} failed: no credentials`);
      assert.equal(error.cause?.message ?? error.cause, 'no credentials');
      return true;
    });
  });
}

test('negotiateAuth starts a context on a first challenge that carries a parameter alone', async () => {
  for (const challenge of ['Negotiate realm="proxy"', 'Negotiate charset=UTF-8']) {
    const { kerberos, made } = fakeKerberos();
    const session = negotiateAuth({ kerberos }).start(new URL('http://proxy.test:8080'), 'a.test:443', { passwordState: null });
    assert.equal(await session.respond([challenge], true), 'Negotiate first', challenge);
    assert.deepEqual(made[0].client.steps, [''], challenge);
  }
});

test('basicAuth reads the realm parameter, not text inside another parameter', async () => {
  const realms = [];
  const auth = basicAuth(({ realm }) => void realms.push(realm));
  for (const challenge of ['Basic charset="realm=evil", realm="corp"', 'Basic realm = "a \\"q\\" b"', 'Basic']) {
    await auth.start(new URL('http://u@proxy.test:8080'), 'a.test:443', { passwordState: null }).respond([challenge], true);
  }
  assert.deepEqual(realms, ['corp', 'a "q" b', null]);
});

const failingBodies = {
  stream: () => {
    const body = new Readable({ read() {} });
    setTimeout(() => body.destroy(Object.assign(new Error('client left'), { code: 'ECONNRESET' })), 100);
    return body;
  },
  'legacy Stream': () => {
    const body = new Stream();
    setTimeout(() => body.emit('error', Object.assign(new Error('client left'), { code: 'ECONNRESET' })), 100);
    return body;
  },
};
for (const [kind, failingBody] of Object.entries(failingBodies)) bounded(`fetch: a ${kind} body that fails while the step connects does not move to the next step`, async () => {
  const slow = net.createServer((client) => {
    sockets.add(client);
    client.on('error', () => {});
    client.once('data', () =>
      setTimeout(() => {
        const upstream = net.connect(tlsPort, '127.0.0.1', () => {
          client.write('HTTP/1.1 200 Connection Established\r\n\r\n');
          client.pipe(upstream).pipe(client);
        });
        sockets.add(upstream);
        upstream.on('error', () => client.destroy());
      }, 300),
    );
  });
  await new Promise((resolve) => slow.listen(0, '127.0.0.1', resolve));
  const next = await scriptedProxy(() => 'ok');
  const dispatcher = new SystemProxyDispatcher({
    routes: new FixedRoutes([`http://127.0.0.1:${slow.address().port}`, next.url]),
    requestTls: { rejectUnauthorized: false },
  });
  try {
    const body = failingBody();
    await assert.rejects(request(tlsUrl('/body-failed'), { dispatcher, method: 'POST', body }), { message: 'client left' });
    assert.deepEqual(next.seen, []);
  } finally {
    await dispatcher.destroy();
    slow.close();
  }
});

bounded('http.Agent: https.request with no protocol tunnels under a low Error.stackTraceLimit', async () => {
  const seen = [];
  const proxy = http.createServer((req, res) => {
    seen.push(`${req.method} ${req.url}`);
    res.end();
  });
  proxy.on('connect', (req, socket) => {
    seen.push(`CONNECT ${req.url}`);
    socket.destroy();
  });
  await new Promise((resolve) => proxy.listen(0, '127.0.0.1', resolve));
  const agent = systemProxyAgent({ routes: new FixedRoutes([`http://127.0.0.1:${proxy.address().port}`]) });
  const limit = Error.stackTraceLimit;
  try {
    Error.stackTraceLimit = 0;
    await new Promise((resolve) => {
      const req = https.request({ host: 'origin.test', path: '/low-limit', agent }, (res) => res.resume().on('end', resolve));
      req.on('error', resolve);
      req.end();
    });
  } finally {
    Error.stackTraceLimit = limit;
    agent.destroy();
    proxy.close();
  }
  assert.deepEqual(seen, ['CONNECT origin.test:443']);
});

bounded("http.Agent: the agent's timeout fires while the last step waits on CONNECT", async () => {
  const silent = await silentProxy();
  const agent = systemProxyAgent({ routes: new FixedRoutes([`http://127.0.0.1:${silent.port}`]), timeout: 300 });
  try {
    const started = Date.now();
    const error = await new Promise((resolve) => {
      const req = https.get(tlsUrl('/agent-timeout'), { agent });
      req.on('timeout', () => req.destroy(new Error('timed out')));
      req.on('error', resolve);
    });
    assert.equal(error.message, 'timed out');
    assert.ok(Date.now() - started < 2_000);
  } finally {
    agent.destroy();
  }
});

bounded('http.Agent: destroy() fails a request still waiting on CONNECT and closes it', async () => {
  const silent = await silentProxy();
  const agent = systemProxyAgent({ routes: new FixedRoutes([`http://127.0.0.1:${silent.port}`]) });
  const error = await new Promise((resolve) => {
    https.get(tlsUrl('/agent-destroyed'), { agent }).on('error', resolve);
    silent.reached.then(() => agent.destroy());
  });
  assert.equal(error.code, 'ERR_PROXY_CLOSED');
  const closed = await Promise.race([silent.closed.then(() => 'closed'), new Promise((r) => setTimeout(() => r('open'), 1_000).unref())]);
  assert.equal(closed, 'closed');
});

bounded('http.Agent: a request destroyed before it connects fails with socket hang up', async () => {
  const silent = await silentProxy();
  const agent = systemProxyAgent({ routes: new FixedRoutes([`http://127.0.0.1:${silent.port}`]) });
  try {
    const error = await new Promise((resolve) => {
      const req = https.get(tlsUrl('/hang-up'), { agent });
      req.on('error', resolve);
      silent.reached.then(() => req.destroy());
    });
    assert.equal(error.code, 'ECONNRESET');
    assert.equal(error.message, 'socket hang up');
    const closed = await Promise.race([silent.closed.then(() => 'closed'), new Promise((r) => setTimeout(() => r('open'), 1_000).unref())]);
    assert.equal(closed, 'closed');
  } finally {
    agent.destroy();
  }
});

bounded('http.Agent: a request destroyed with an error before its route is read fails with it', async () => {
  const agent = systemProxyAgent({ routes: new FixedRoutes(['direct']) });
  const mine = new Error('mine');
  try {
    const error = await new Promise((resolve) => {
      const req = http.get(`http://127.0.0.1:${plainPort}/early`, { agent });
      req.on('error', resolve);
      req.destroy(mine);
    });
    assert.equal(error, mine);
  } finally {
    agent.destroy();
  }
});

bounded('http.Agent: a destroy() the caller wrapped stays in place after the socket comes', async () => {
  const agent = systemProxyAgent({ routes: new FixedRoutes(['direct']) });
  try {
    let wrapped = 0;
    const req = http.get(`http://127.0.0.1:${plainPort}/wrapped`, { agent });
    const original = req.destroy;
    const wrapper = function (...args) {
      wrapped += 1;
      return original.apply(this, args);
    };
    req.destroy = wrapper;
    await once(req, 'response');
    assert.equal(req.destroy, wrapper);
    req.destroy();
    assert.equal(wrapped, 1);
  } finally {
    agent.destroy();
  }
});

for (const [client, send] of [
  [
    'http.Agent',
    async (env, target) => {
      const agent = systemProxyAgent({ env, precedence: 'before-system', watch: false });
      try {
        return await new Promise((resolve, reject) =>
          (target.startsWith('https:') ? https : http)
            .get(target, { agent, rejectUnauthorized: false }, (res) => res.resume().on('end', resolve))
            .on('error', reject),
        );
      } finally {
        agent.destroy();
      }
    },
  ],
  [
    'fetch',
    async (env, target) => {
      const dispatcher = new SystemProxyDispatcher({ env, precedence: 'before-system', watch: false, requestTls: { rejectUnauthorized: false } });
      try {
        await (await request(target, { dispatcher })).body.text();
      } finally {
        await dispatcher.destroy();
      }
    },
  ],
]) {
  for (const [userinfo, expected] of [
    ['alice:@', 'Basic YWxpY2U6'],
    ['alice@', undefined],
  ]) {
    bounded(`${client}: a proxy URL with ${userinfo} sends ${expected ? 'an empty password' : 'no Basic'}`, async () => {
      const proxy = await scriptedProxy(() => 'ok');
      const step = proxy.url.replace('user:pass@', userinfo);
      await send({ http_proxy: step, https_proxy: step }, `http://origin.test:${plainPort}/empty-password`);
      await send({ http_proxy: step, https_proxy: step }, tlsUrl('/empty-password'));
      assert.deepEqual(
        proxy.seen.map(([, method, authorization]) => [method, authorization]),
        [
          ['GET', expected],
          ['CONNECT', expected],
        ],
      );
    });
  }
}

bounded('http.Agent: a request whose proxy refuses it emits no timeout after it closes', async () => {
  const dead = await listen(net.createServer());
  const port = dead.address().port;
  await new Promise((resolve) => dead.close(resolve));
  const agent = systemProxyAgent({ routes: new FixedRoutes([`http://127.0.0.1:${port}`]) });
  const events = [];
  try {
    await new Promise((resolve) => {
      const req = https.get(tlsUrl('/refused'), { agent, timeout: 300 });
      req.on('timeout', () => events.push('timeout'));
      req.on('error', () => events.push('error'));
      req.on('close', () => {
        events.push('close');
        resolve();
      });
    });
    await new Promise((r) => setTimeout(r, 500));
  } finally {
    agent.destroy();
  }
  assert.deepEqual(events, ['error', 'close']);
});

bounded('http.Agent: aborting the request signal closes a CONNECT still waiting on the proxy', async () => {
  const silent = await silentProxy();
  const agent = systemProxyAgent({ routes: new FixedRoutes([`http://127.0.0.1:${silent.port}`]) });
  const controller = new AbortController();
  try {
    const error = await new Promise((resolve) => {
      https.get(tlsUrl('/signal'), { agent, signal: controller.signal }).on('error', resolve);
      silent.reached.then(() => controller.abort());
    });
    assert.equal(error.name, 'AbortError');
    const closed = await Promise.race([silent.closed.then(() => 'closed'), new Promise((r) => setTimeout(() => r('open'), 2_000).unref())]);
    assert.equal(closed, 'closed');
  } finally {
    agent.destroy();
  }
});

bounded('http.Agent: a signal already aborted fails the request before its route is read', async () => {
  const routes = new FixedRoutes(['direct']);
  let read = 0;
  routes.route = async () => (read += 1, routes.fixed);
  const agent = systemProxyAgent({ routes });
  const controller = new AbortController();
  controller.abort('gone');
  try {
    const error = await new Promise((resolve) =>
      http.get(`http://127.0.0.1:${plainPort}/`, { agent, signal: controller.signal }).on('error', resolve),
    );
    assert.equal(error.name, 'AbortError');
    assert.equal(error.cause, 'gone');
    assert.equal(read, 0);
  } finally {
    agent.destroy();
  }
});

for (const [what, write] of [
  ['a string', (req) => req.write('abc')],
  ['a Buffer', (req) => req.write(Buffer.from('abc'))],
  ['Expect', () => {}],
]) {
  test(`a request rewritten and put back keeps its queued size, after ${what}`, () => {
    const req = http.request({ host: 'a.test', path: '/q', method: 'POST', agent: { addRequest() {} }, headers: what === 'Expect' ? { expect: '100-continue' } : {} });
    req.on('error', () => {});
    write(req);
    const saved = saveRequest(req);
    rewriteHeader(req, () => {
      req.path = 'http://a.test/q';
      req.setHeader('Proxy-Authorization', 'Basic eDp5');
    });
    const rewritten = String(req.outputData[0].data);
    assert.match(rewritten, /^POST http:\/\/a\.test\/q HTTP\/1\.1\r\n/);
    assert.match(rewritten, /\r\nProxy-Authorization: Basic eDp5\r\n/i);
    restoreRequest(req, saved);
    assert.match(String(req.outputData[0].data), /^POST \/q HTTP\/1\.1\r\n/);
    const queued = req.outputData.reduce((sum, entry) => sum + entry.data.length, 0);
    assert.equal(req.outputSize, queued);
    assert.doesNotMatch(req.outputData.map((entry) => String(entry.data)).join(''), /proxy-|http:\/\//i);
    req.destroy();
  });
}

bounded('http.Agent: an idle connection of every kind of step waits 5 s', async () => {
  const proxy = await scriptedProxy(() => 'ok');
  const forwarding = await listen(
    http.createServer((req, res) => {
      http.get(req.url.replace('origin.test', '127.0.0.1'), (answer) => {
        const chunks = [];
        answer.on('data', (chunk) => chunks.push(chunk));
        answer.on('end', () => res.end(Buffer.concat(chunks)));
      });
    }),
  );
  servers.push(forwarding);
  const socksPlain = await socks5Proxy(plainPort);
  const socksTls = await socks5Proxy(tlsPort);
  const next = await scriptedProxy(() => 'ok');
  const plain = `http://origin.test:${plainPort}/idle`;
  const cases = [
    ['direct http:', 'direct', `http://127.0.0.1:${plainPort}/idle`],
    ['direct https:', 'direct', `https://127.0.0.1:${tlsPort}/idle`],
    ['forward', `http://127.0.0.1:${forwarding.address().port}`, plain],
    ['CONNECT', proxy.url, tlsUrl('/idle')],
    ['SOCKS http:', `socks5h://u:p@127.0.0.1:${socksPlain.port}`, plain],
    ['SOCKS https:', `socks5h://u:p@127.0.0.1:${socksTls.port}`, tlsUrl('/idle')],
  ];
  for (const [kind, step, target] of cases) {
    for (const steps of [[step], [step, next.url]]) {
      const agent = systemProxyAgent({ routes: new FixedRoutes(steps) });
      try {
        const socket = await new Promise((resolve, reject) =>
          (target.startsWith('https:') ? https : http)
            .get(target, { agent, rejectUnauthorized: false }, (res) => {
              const { socket } = res;
              res.resume();
              res.on('end', () => setImmediate(() => resolve(socket)));
            })
            .on('error', reject),
        );
        assert.equal(socket.timeout, 5_000, `${kind}, ${steps.length} step(s)`);
      } finally {
        agent.destroy();
      }
    }
  }
  assert.deepEqual(next.seen, []);
});

for (const [client, via] of [
  ['http.Agent', viaAgent],
  ['fetch', viaFetch],
]) {
  bounded(`${client}: a TLS handshake that stalls behind a SOCKS step hands the request on`, async () => {
    const silent = await silentProxy();
    const socks = await socks5Proxy(silent.port);
    const next = await scriptedProxy(() => 'ok');
    const steps = [`socks5h://u:p@127.0.0.1:${socks.port}`, next.url];
    assert.equal(await via(steps, { connectTimeout: 300 }, tlsUrl('/socks-tls')), 'origin saw /socks-tls');
    assert.equal(next.seen.length, 1);
    const outcome = await Promise.race([silent.closed.then(() => 'closed'), new Promise((r) => setTimeout(() => r('open'), 2_000).unref())]);
    assert.equal(outcome, 'closed');
  });
}

bounded('http.Agent: a CONNECT names an IPv6 destination without its zone id', async () => {
  const proxy = await scriptedProxy(() => 'ok');
  const agent = systemProxyAgent({ routes: new FixedRoutes([proxy.url]) });
  try {
    await new Promise((resolve) =>
      https
        .get({ agent, host: 'fe80::1%lo', port: 9, path: '/zone', rejectUnauthorized: false }, (res) => res.resume().on('end', resolve))
        .on('error', resolve),
    );
  } finally {
    agent.destroy();
  }
  assert.deepEqual(proxy.targets, [['[fe80::1]:9', '[fe80::1]:9']]);
});

bounded('fetch: destroy() ends a request still on the agent of older settings', async () => {
  const hanging = await listen(net.createServer((socket) => sockets.add(socket)));
  servers.push(hanging);
  const routes = new FixedRoutes(['direct']);
  const dispatcher = new SystemProxyDispatcher({ routes });
  const reached = once(hanging, 'connection');
  const pending = request(`http://127.0.0.1:${hanging.address().port}/never`, { dispatcher });
  pending.catch(() => {});
  await reached;
  routes.generation += 1;
  await (await request(`http://127.0.0.1:${plainPort}/newer`, { dispatcher })).body.text();
  const closed = dispatcher.close();
  await dispatcher.destroy();
  await assert.rejects(pending);
  const outcome = await Promise.race([closed.then(() => 'closed'), new Promise((r) => setTimeout(() => r('pending'), 2_000).unref())]);
  assert.equal(outcome, 'closed');
});

bounded('fetch: destroy() ends a request queued on the agent of older settings', async () => {
  const seen = [];
  const origin = await listen(
    http.createServer((req, res) => {
      seen.push(req.url);
      if (req.url !== '/hang') res.end('ok');
    }),
  );
  servers.push(origin);
  const routes = new FixedRoutes(['direct']);
  const dispatcher = new SystemProxyDispatcher({ routes, connections: 1 });
  const base = `http://127.0.0.1:${origin.address().port}`;
  const hanging = request(`${base}/hang`, { dispatcher });
  hanging.catch(() => {});
  while (seen.length === 0) await new Promise((r) => setTimeout(r, 10));
  const queued = request(`${base}/queued`, { dispatcher });
  queued.catch(() => {});
  await new Promise((r) => setTimeout(r, 50));
  routes.generation += 1;
  await (await request(`http://127.0.0.1:${plainPort}/newer`, { dispatcher })).body.text();
  await dispatcher.destroy();
  await assert.rejects(hanging, { code: 'ERR_PROXY_CLOSED' });
  await assert.rejects(queued, { code: 'ERR_PROXY_CLOSED' });
  assert.deepEqual(seen, ['/hang']);
});

bounded('a Proxy-Authenticate that lists several challenges reaches respond one by one', async () => {
  const listed = 'Basic realm="a, b", Negotiate abc==, NTLM, Digest realm=x, nonce="n"';
  const proxy = await rawProxy([`HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: ${listed}\r\nProxy-Authenticate: Token\r\nContent-Length: 0\r\n\r\n`]);
  const given = [];
  const auth = { start: () => ({ respond: async (challenges) => void given.push(challenges) }) };
  await assert.rejects(openTunnel({ proxy: proxy.url, host: 'a.test', port: 443, auth }), refused(407));
  assert.deepEqual(given, [['Basic realm="a, b"', 'Negotiate abc==', 'NTLM', 'Digest realm=x, nonce="n"', 'Token']]);
});

bounded('basicAuth reads a realm given as a token', async () => {
  const proxy = await rawProxy(['HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Negotiate, Basic realm=corp\r\nContent-Length: 0\r\n\r\n']);
  const realms = [];
  const auth = basicAuth(({ realm }) => void realms.push(realm));
  await assert.rejects(openTunnel({ proxy: proxy.url, host: 'a.test', port: 443, auth }), refused(407));
  assert.deepEqual(realms, ['corp']);
});

bounded('a proxy URL whose user name decodes to a colon sends no Basic', async () => {
  const proxy = await rawProxy(['HTTP/1.1 200 OK\r\n\r\n']);
  const url = new URL(proxy.url);
  url.username = 'us%3Aer';
  url.password = 'pw';
  await assert.rejects(openTunnel({ proxy: url, host: 'a.test', port: 443 }), TypeError);
});

test('Routes.resolve reads a failed route again after a change', async () => {
  const routes = new FixedRoutes(['direct']);
  let calls = 0;
  routes.route = async () => {
    calls += 1;
    if (calls === 1) {
      routes.generation += 1;
      return { kind: 'pac', url: 'http://pac.test/' };
    }
    return routes.fixed;
  };
  assert.deepEqual(await routes.resolve('http://a.test/', () => true), { steps: ['direct'], generation: 1 });
});

bounded('fetch: a request with no usable origin fails without holding close()', async () => {
  const dispatcher = new SystemProxyDispatcher({ routes: new FixedRoutes(['direct']) });
  await assert.rejects(dispatcher.request({ path: '/x', method: 'GET' }), TypeError);
  const outcome = await Promise.race([dispatcher.close().then(() => 'closed'), new Promise((r) => setTimeout(() => r('pending'), 2_000).unref())]);
  assert.equal(outcome, 'closed');
});

bounded('fetch: the dispatcher passes on the hooks undici calls only where a handler has them', async () => {
  const dispatcher = new SystemProxyDispatcher({ routes: new FixedRoutes(['direct']) });
  const called = new Set();
  await new Promise((resolve, reject) => {
    dispatcher.dispatch(
      { origin: `http://127.0.0.1:${plainPort}`, path: '/hooks', method: 'POST', body: 'x' },
      {
        onRequestStart() {},
        onRequestSent: () => called.add('onRequestSent'),
        onBodySent: () => called.add('onBodySent'),
        onResponseStarted: () => called.add('onResponseStarted'),
        onResponseStart() {},
        onResponseData() {},
        onResponseEnd: resolve,
        onResponseError: (_, error) => reject(error),
      },
    );
  });
  await dispatcher.close();
  assert.deepEqual([...called].sort(), ['onBodySent', 'onRequestSent', 'onResponseStarted']);
});

bounded('fetch: a legacy handler with only onData and onComplete is given the body', async () => {
  const dispatcher = new SystemProxyDispatcher({ routes: new FixedRoutes(['direct']) });
  const chunks = [];
  await new Promise((resolve) => {
    dispatcher.dispatch(
      { origin: `http://127.0.0.1:${plainPort}`, path: '/legacy', method: 'GET' },
      { onConnect() {}, onData: (chunk) => void chunks.push(chunk), onComplete: resolve },
    );
  });
  await dispatcher.close();
  assert.equal(Buffer.concat(chunks).toString(), 'origin saw /legacy');
});

bounded('fetch: a handler with onResponseError but no onRequestStart has undici\'s error', async () => {
  const dispatcher = new SystemProxyDispatcher({ routes: new FixedRoutes(['direct']) });
  const error = await new Promise((resolve) => {
    dispatcher.dispatch(
      { origin: 'http://127.0.0.1:1', path: '/', method: 'GET' },
      { onResponseError: (_, given) => resolve(given), onResponseEnd() {} },
    );
  });
  await dispatcher.close();
  assert.equal(error.code, 'UND_ERR_INVALID_ARG');
  assert.equal(error.message, 'invalid onRequestStart method');
});

for (const [form, headers] of [
  ['an object', { 'Proxy-Authorization': 'Basic c2VjcmV0' }],
  ['an array', ['proxy-authorization', 'Basic c2VjcmV0']],
]) {
  bounded(`http.Agent: a Proxy-Authorization set on the request as ${form} is refused`, async () => {
    const agent = systemProxyAgent({ routes: new FixedRoutes(['http://127.0.0.1:9', 'direct']) });
    const get = (headers) =>
      new Promise((resolve, reject) => {
        http
          .get({ host: '127.0.0.1', port: plainPort, path: '/pa', agent, headers }, (res) => {
            res.setEncoding('utf8');
            let body = '';
            res.on('data', (chunk) => (body += chunk));
            res.on('end', () => resolve(body));
          })
          .on('error', reject);
      });
    const seen = originSeen.length;
    await assert.rejects(get(headers), { code: 'ERR_INVALID_ARG_VALUE' });
    assert.equal(originSeen.length, seen);
    assert.equal(await get(Array.isArray(headers) ? ['host', `127.0.0.1:${plainPort}`] : { 'X-Other': 'a' }), 'origin saw /pa');
    agent.destroy();
  });
}

bounded('http.Agent: a Proxy-Authorization set while the route is read is refused', async () => {
  class SlowRoutes extends FixedRoutes {
    async resolve(...args) {
      await new Promise((resolve) => setTimeout(resolve, 100));
      return super.resolve(...args);
    }
  }
  const agent = systemProxyAgent({ routes: new SlowRoutes(['http://127.0.0.1:9', 'direct']) });
  const seen = originSeen.length;
  try {
    const req = http.request({ host: '127.0.0.1', port: plainPort, path: '/pa-late', agent });
    const outcome = new Promise((resolve) => {
      req.on('response', (res) => resolve(`response ${res.resume().statusCode}`));
      req.on('error', (error) => resolve(error.code));
    });
    setTimeout(() => req.setHeader('Proxy-Authorization', 'Basic c2VjcmV0').end(), 20);
    assert.equal(await outcome, 'ERR_INVALID_ARG_VALUE');
    assert.equal(originSeen.length, seen);
  } finally {
    agent.destroy();
  }
});

for (const [form, headers] of [
  ['an object', { 'proxy-authorization': 'Basic c2VjcmV0' }],
  ['an array', ['Proxy-Authorization', 'Basic c2VjcmV0']],
  ['a Map', new Map([['Proxy-Authorization', 'Basic c2VjcmV0']])],
]) {
  bounded(`fetch: a Proxy-Authorization set on the request as ${form} is refused`, async () => {
    const dispatcher = new SystemProxyDispatcher({ routes: new FixedRoutes(['http://127.0.0.1:9', 'direct']) });
    const url = `http://127.0.0.1:${plainPort}/pa`;
    const seen = originSeen.length;
    await assert.rejects(request(url, { dispatcher, headers }), { code: 'ERR_INVALID_ARG_VALUE' });
    assert.equal(originSeen.length, seen);
    const other = headers instanceof Map ? new Map([['x-other', 'a']]) : { 'x-other': 'a' };
    assert.equal(await (await request(url, { dispatcher, headers: other })).body.text(), 'origin saw /pa');
    await dispatcher.close();
  });
}

for (const [form, headers] of [
  ['a Set of strings', new Set(['x-a', '1'])],
  ['an entry of three', (function* () { yield ['x-a', '1']; yield ['x-b', '2', '3']; })()],
]) {
  bounded(`fetch: iterable headers with ${form} are refused as undici refuses them`, async () => {
    const dispatcher = new SystemProxyDispatcher({ routes: new FixedRoutes(['direct']) });
    const url = `http://127.0.0.1:${plainPort}/pairs`;
    const seen = originSeen.length;
    await assert.rejects(request(url, { dispatcher, headers }), { code: 'UND_ERR_INVALID_ARG', message: 'headers must be in key-value pair format' });
    assert.equal(originSeen.length, seen);
    await dispatcher.close();
  });
}

for (const [step, form, headers] of [
  ['direct', 'a Map', () => new Map([['x-a', '1']])],
  ['forwarded', 'a Map', () => new Map([['x-a', '1']])],
  ['forwarded', 'an object', () => ({ 'x-a': '1' })],
]) {
  bounded(`dispatch: options with a body on their prototype send that body, ${step}, headers ${form}`, async () => {
    const echo = http.createServer(async (req, res) => {
      let body = '';
      for await (const chunk of req) body += chunk;
      res.end(`${req.method} ${req.headers['x-a']} ${body}`);
    });
    await new Promise((resolve) => echo.listen(0, '127.0.0.1', resolve));
    const local = `http://127.0.0.1:${echo.address().port}`;
    const dispatcher = new SystemProxyDispatcher({ routes: new FixedRoutes([step === 'direct' ? 'direct' : local]) });
    class Options {
      origin = step === 'direct' ? local : 'http://origin.test';
      path = '/';
      headers = headers();
      get method() {
        return 'POST';
      }
      get body() {
        return 'hello';
      }
    }
    try {
      const { body } = await dispatcher.request(new Options());
      assert.equal(await body.text(), 'POST 1 hello');
    } finally {
      await dispatcher.close();
      echo.close();
    }
  });
}

bounded('fetch: an object of headers is read by its keys under an iterator on Object.prototype', async () => {
  const dispatcher = new SystemProxyDispatcher({ routes: new FixedRoutes(['http://127.0.0.1:9', 'direct']) });
  const seen = originSeen.length;
  let pending;
  Object.prototype[Symbol.iterator] = function* () { yield ['x-other', 'a']; };
  try {
    pending = request(`http://127.0.0.1:${plainPort}/pa`, { dispatcher, headers: { 'proxy-authorization': 'Basic c2VjcmV0' } });
  } finally {
    delete Object.prototype[Symbol.iterator];
  }
  await assert.rejects(pending, { code: 'ERR_INVALID_ARG_VALUE' });
  assert.equal(originSeen.length, seen);
  await dispatcher.close();
});

bounded('fetch: destroy(error) fails a request still waiting on CONNECT with that error', async () => {
  const silent = await silentProxy();
  const dispatcher = new SystemProxyDispatcher({ routes: new FixedRoutes([`http://127.0.0.1:${silent.port}`]), connectTimeout: 5_000 });
  const pending = request(tlsUrl('/destroyed-with'), { dispatcher });
  pending.catch(() => {});
  await silent.reached;
  const mine = new Error('mine');
  await dispatcher.destroy(mine);
  await assert.rejects(pending, (error) => error === mine || error.cause === mine);
});

bounded('http.Agent: a destination on port 80 is routed and forwarded without the port', async () => {
  const proxy = await scriptedProxy(() => 'ok');
  const routes = new RecordingRoutes([proxy.url]);
  const agent = systemProxyAgent({ routes });
  try {
    await new Promise((resolve) =>
      http.get({ agent, host: 'origin.test', port: 80, path: '/default-port' }, (res) => res.resume().on('end', resolve)).on('error', resolve),
    );
  } finally {
    agent.destroy();
  }
  assert.deepEqual(routes.urls, ['http://origin.test/default-port']);
  assert.equal(proxy.targets[0]?.[0], 'http://origin.test/default-port');
});

function recordingLookup() {
  const names = [];
  const lookup = (hostname, options, callback) => {
    names.push(hostname);
    if (options.all) callback(null, [{ address: '127.0.0.1', family: 4 }]);
    else callback(null, '127.0.0.1', 4);
  };
  return { names, lookup };
}

bounded('http.Agent: lookup resolves the name of a proxy of every kind', async () => {
  const plainProxy = await scriptedProxy(() => 'ok');
  const secureProxy = await scriptedProxy(() => 'ok', { secure: true });
  const socks = await socks5Proxy();
  const named = (url) => url.replace('127.0.0.1', 'proxy.test');
  const socksStep = `socks5h://u:p@proxy.test:${socks.port}`;
  const plain = (path) => `http://origin.test:${plainPort}${path}`;
  const cases = [
    ['CONNECT', [named(plainProxy.url)], {}, tlsUrl('/lookup-connect')],
    ['forwarded', [named(plainProxy.url)], {}, plain('/lookup-forward')],
    ['https: proxy', [named(secureProxy.url)], { proxyTls: trustProxyOnly(secureProxy.cert) }, tlsUrl('/lookup-secure')],
    ['SOCKS', [socksStep], {}, plain('/lookup-socks')],
    ['SOCKS probe', [socksStep, 'direct'], {}, plain('/lookup-probe')],
  ];
  for (const [kind, steps, options, target] of cases) {
    const { names, lookup } = recordingLookup();
    const path = new URL(target).pathname;
    assert.equal(await viaAgent(steps, { lookup, ...options }, target), `origin saw ${path}`, kind);
    assert.ok(names.includes('proxy.test'), `${kind}: ${JSON.stringify(names)}`);
  }
  assert.equal(socks.credentials.length, 2);
});

bounded("http.Agent: a socks5 step looks the destination up with the request's family and hints", async () => {
  const socks = await socks5Proxy();
  const asked = [];
  const lookup = (hostname, options, callback) => {
    asked.push([hostname, options.family, options.hints]);
    if (options.all) callback(null, [{ address: '127.0.0.1', family: 4 }]);
    else callback(null, '127.0.0.1', 4);
  };
  const target = `http://origin.test:${plainPort}/socks5-family`;
  const request = { family: 4, hints: dns.ADDRCONFIG, lookup };
  assert.equal(await viaAgent([`socks5://u:p@127.0.0.1:${socks.port}`], {}, target, request), 'origin saw /socks5-family');
  assert.deepEqual(asked.find(([hostname]) => hostname === 'origin.test'), ['origin.test', 4, dns.ADDRCONFIG]);
});

bounded('http.Agent: the probe of a SOCKS step takes socketOptions, as its connection does', async () => {
  const socks = await socks5Proxy();
  const { names, lookup } = recordingLookup();
  const target = `http://origin.test:${plainPort}/socket-options-probe`;
  const steps = [`socks5h://u:p@proxy.test:${socks.port}`, 'direct'];
  assert.equal(await viaAgent(steps, { socketOptions: { lookup } }, target), 'origin saw /socket-options-probe');
  assert.ok(names.includes('proxy.test'), JSON.stringify(names));
  assert.equal(socks.credentials.length, 1);
});

bounded('http.Agent: localAddress reaches the connection to a proxy of every kind', async () => {
  const plainProxy = await scriptedProxy(() => 'ok');
  const secureProxy = await scriptedProxy(() => 'ok', { secure: true });
  const socks = await socks5Proxy();
  const plain = `http://origin.test:${plainPort}/local-address`;
  const cases = [
    ['CONNECT', plainProxy.url, {}, tlsUrl('/local-address')],
    ['forwarded', plainProxy.url, {}, plain],
    ['https: proxy', secureProxy.url, { proxyTls: trustProxyOnly(secureProxy.cert) }, tlsUrl('/local-address')],
    ['SOCKS', `socks5h://u:p@127.0.0.1:${socks.port}`, {}, plain],
  ];
  for (const [kind, step, options, target] of cases) {
    await assert.rejects(viaAgent([step], { localAddress: '192.0.2.1', ...options }, target), (error) => {
      assert.match(`${error.code} ${error.message}`, /EADDRNOTAVAIL|address/i, kind);
      return true;
    });
  }
  assert.deepEqual([plainProxy.seen, secureProxy.seen, socks.credentials], [[], [], []]);
});

const withRequestTls = [
  ['http.Agent', (steps, options, target, tls) => viaAgent(steps, options, target, tls)],
  ['fetch', (steps, options, target, tls) => viaFetch(steps, { ...options, requestTls: tls }, target)],
];

for (const [client, via] of withRequestTls) {
  bounded(`${client}: the certificate of an IP destination is checked against the IP, through every proxy`, async () => {
    const plainProxy = await scriptedProxy(() => 'ok');
    const secureProxy = await scriptedProxy(() => 'ok', { secure: true });
    const socks = await socks5Proxy(tlsPort);
    const target = `https://192.0.2.1:${tlsPort}/ip-identity`;
    const cases = [
      ['CONNECT', plainProxy.url, {}],
      ['https: proxy', secureProxy.url, { proxyTls: trustProxyOnly(secureProxy.cert) }],
      ['SOCKS', `socks5h://u:p@127.0.0.1:${socks.port}`, {}],
    ];
    const connect = tls.connect;
    const sni = [];
    tls.connect = function (...args) {
      const options = args.find((arg) => typeof arg === 'object' && arg !== null);
      if (options && 'servername' in options) sni.push(options.servername);
      return connect.apply(this, args);
    };
    try {
      for (const [kind, step, options] of cases) {
        const names = [];
        const checkServerIdentity = (name) => void names.push(name);
        assert.equal(await via([step], options, target, { ca: originCert, checkServerIdentity }), 'origin saw /ip-identity', kind);
        assert.deepEqual(names, ['192.0.2.1'], kind);
      }
    } finally {
      tls.connect = connect;
    }
    assert.deepEqual(sni.filter((name) => net.isIP(name ?? '')), [], 'an IP address is never sent as the server name');
  });
}

for (const [client, via] of withRequestTls) {
  bounded(`${client}: a certificate for the proxy's address fails an IP destination, without the next step`, async () => {
    const origin = async (ip) => {
      const { key, cert } = selfSigned('origin', { ips: [ip] });
      const server = await listen(https.createServer({ key, cert }, (req, res) => res.end(`origin saw ${req.url}`)));
      servers.push(server);
      return { port: server.address().port, cert };
    };
    const next = await scriptedProxy(() => 'ok');
    for (const [ip, passes] of [['192.0.2.1', true], ['127.0.0.1', false]]) {
      const { port, cert } = await origin(ip);
      const plainProxy = await scriptedProxy(() => 'ok');
      const secureProxy = await scriptedProxy(() => 'ok', { secure: true });
      const socks = await socks5Proxy(port);
      const target = `https://192.0.2.1:${port}/ip-check`;
      const cases = [
        ['CONNECT', plainProxy.url, {}],
        ['https: proxy', secureProxy.url, { proxyTls: trustProxyOnly(secureProxy.cert) }],
        ['SOCKS', `socks5h://u:p@127.0.0.1:${socks.port}`, {}],
      ];
      for (const [kind, step, options] of cases) {
        for (const steps of [[step, next.url], [step]]) {
          const reached = via(steps, options, target, { ca: cert });
          if (passes) {
            assert.equal(await reached, 'origin saw /ip-check', kind);
          } else {
            await assert.rejects(reached, (error) => {
              assert.match(`${error.code} ${error.cause?.code}`, /ERR_TLS_CERT_ALTNAME_INVALID/, `${kind} ${steps.length}`);
              return true;
            });
          }
        }
      }
    }
    assert.deepEqual(next.seen, []);
  });
}

async function resettingSocksSteps() {
  const resetting = await listen(
    net.createServer((socket) => {
      sockets.add(socket);
      socket.on('error', () => {});
      socket.once('data', () => socket.resetAndDestroy());
    }),
  );
  servers.push(resetting);
  const first = await socks5Proxy(resetting.address().port);
  const second = await socks5Proxy(tlsPort);
  const steps = [`socks5h://u:p@127.0.0.1:${first.port}`, `socks5h://u:p@127.0.0.1:${second.port}`];
  return { first, second, steps };
}

bounded('http.Agent: a handshake the destination resets through a SOCKS step keeps the request on that step', async () => {
  const { first, second, steps } = await resettingSocksSteps();
  await assert.rejects(viaAgent(steps, {}, tlsUrl('/reset-handshake'), { ca: originCert }), { code: 'ECONNRESET' });
  assert.deepEqual([first.credentials.length, second.credentials.length], [1, 0]);
});

bounded('fetch: a handshake the destination resets through a SOCKS step hands the request on', async () => {
  const { first, second, steps } = await resettingSocksSteps();
  assert.equal(await viaFetch(steps, {}, tlsUrl('/reset-handshake')), 'origin saw /reset-handshake');
  assert.deepEqual([first.credentials.length, second.credentials.length], [1, 1]);
});

bounded('http.Agent: a request to a socketPath goes to the local socket, past every proxy', async () => {
  const name = `node-http-ipc-${process.pid}`;
  const path = process.platform === 'win32' ? join('\\\\?\\pipe', name) : join(tmpdir(), `${name}.sock`);
  const local = http.createServer((req, res) => res.end(`local saw ${req.url}`));
  await new Promise((resolve) => local.listen(path, resolve));
  servers.push(local);
  const proxy = await scriptedProxy(() => 'ok');
  for (const steps of [[proxy.url], [proxy.url, 'direct'], ['direct', proxy.url]]) {
    const agent = systemProxyAgent({ routes: new FixedRoutes(steps) });
    try {
      const text = await new Promise((resolve, reject) =>
        http
          .get({ socketPath: path, path: '/ipc', agent, headers: { 'Proxy-Authorization': 'Basic eDp5' } }, (res) => {
            let body = '';
            res.on('data', (chunk) => (body += chunk));
            res.on('end', () => resolve(body));
          })
          .on('error', reject),
      );
      assert.equal(text, 'local saw /ipc', steps.join(' '));
    } finally {
      agent.destroy();
    }
  }
  assert.deepEqual(proxy.seen, []);
});

bounded('http.Agent: the agent timeout reaches a new connection through each kind of step', async () => {
  const mute = await listen(
    net.createServer((socket) => {
      sockets.add(socket);
      socket.on('error', () => {});
    }),
  );
  servers.push(mute);
  const port = mute.address().port;
  const forward = await scriptedProxy(() => 'ok');
  const socks = await socks5Proxy(port);
  const cases = [
    [[forward.url], `http://origin.test:${port}/forward`],
    [[forward.url, 'direct'], `http://origin.test:${port}/forward-first`],
    [[`socks5h://u:p@127.0.0.1:${socks.port}`], `http://origin.test:${port}/socks`],
    [[`socks5h://u:p@127.0.0.1:${socks.port}`, 'direct'], `http://origin.test:${port}/socks-first`],
  ];
  for (const [steps, target] of cases) {
    const agent = systemProxyAgent({ routes: new FixedRoutes(steps), timeout: 200 });
    try {
      const outcome = await new Promise((resolve) => {
        const req = http.get(target, { agent });
        req.on('timeout', () => {
          resolve('timeout');
          req.destroy();
        });
        req.on('error', () => {});
        req.on('response', () => resolve('response'));
        setTimeout(() => resolve('no timeout'), 2_000).unref();
      });
      assert.equal(outcome, 'timeout', steps.join(' '));
    } finally {
      agent.destroy();
    }
  }
});

bounded('openTunnel reads a refusal whose headers are named after object properties', async () => {
  const proxy = await listen(
    net.createServer((client) => {
      sockets.add(client);
      client.on('error', () => {});
      client.once('data', () =>
        client.end(
          'HTTP/1.1 403 Forbidden\r\nConstructor: a\r\n__proto__: b\r\ntoString: c\r\nContent-Length: 0\r\n\r\n',
        ),
      );
    }),
  );
  servers.push(proxy);
  await assert.rejects(
    openTunnel({ proxy: new URL(`http://127.0.0.1:${proxy.address().port}`), host: 'a.test', port: 443, timeout: 3_000 }),
    (error) => {
      assert.ok(error instanceof ProxyTunnelError, `${error?.name}: ${error?.message}`);
      assert.equal(error.statusCode, 403);
      assert.deepEqual(
        [error.headers.constructor, error.headers.__proto__, error.headers.tostring],
        [['a'], ['b'], ['c']],
      );
      return true;
    },
  );
});

bounded('fetch: destroy() fails a queued request with ERR_PROXY_CLOSED too', async () => {
  const slow = await listen(http.createServer((req, res) => setTimeout(() => res.end('late'), 1_000)));
  servers.push(slow);
  const target = `http://127.0.0.1:${slow.address().port}/`;
  const dispatcher = new SystemProxyDispatcher({ routes: new FixedRoutes(['direct']), connections: 1 });
  const code = (pending) => pending.then(() => 'answered', (error) => error.code ?? error.cause?.code);
  const started = code(request(target, { dispatcher }));
  const queued = code(request(target, { dispatcher }));
  await new Promise((resolve) => setTimeout(resolve, 200));
  await dispatcher.destroy();
  assert.deepEqual([await started, await queued], ['ERR_PROXY_CLOSED', 'ERR_PROXY_CLOSED']);
});

bounded('openTunnel fails an answer head over 64 KiB that arrives whole', async () => {
  const proxy = await listen(
    net.createServer((client) => {
      sockets.add(client);
      client.on('error', () => {});
      client.once('data', () =>
        client.write(`HTTP/1.1 200 Connection Established\r\nX-Pad: ${'a'.repeat(65_496)}\r\n\r\n`),
      );
    }),
  );
  servers.push(proxy);
  await assert.rejects(
    openTunnel({ proxy: new URL(`http://127.0.0.1:${proxy.address().port}`), host: 'a.test', port: 443, timeout: 3_000 }),
    /head too long/,
  );
});

for (const [client, via] of [
  ['http.Agent', viaAgent],
  ['fetch', viaFetch],
]) {
  for (const [scheme, target] of [
    ['http:', () => `http://origin.test:${plainPort}/dead-socks`],
    ['https:', () => tlsUrl('/dead-socks')],
  ]) {
    bounded(`${client}: a SOCKS step that refuses the connection hands an ${scheme} request on`, async () => {
      const next = await scriptedProxy(() => 'ok');
      const text = await via(['socks5h://127.0.0.1:1', next.url], {}, target());
      assert.match(text, /saw \/dead-socks$/);
      assert.equal(next.targets.length, 1);
    });
  }
}

for (const [client, via] of [
  ['http.Agent', viaAgent],
  ['fetch', viaFetch],
]) {
  bounded(`${client}: a SOCKS proxy that closes during its handshake hands the request on`, async () => {
    for (const close of [(socket) => socket.end(), (socket) => socket.resetAndDestroy()]) {
      const proxy = await listen(
        net.createServer((socket) => {
          sockets.add(socket);
          socket.on('error', () => {});
          socket.once('data', () => close(socket));
        }),
      );
      servers.push(proxy);
      const next = await scriptedProxy(() => 'ok');
      const step = `socks5h://127.0.0.1:${proxy.address().port}`;
      const text = await via([step, next.url], { connectTimeout: 1_000 }, `http://origin.test:${plainPort}/socks-closed`);
      assert.equal(text, 'origin saw /socks-closed');
      assert.equal(next.targets.length, 1);
    }
  });

  bounded(`${client}: a SOCKS proxy's refusal stays with its step`, async () => {
    const proxy = await listen(
      net.createServer((socket) => {
        sockets.add(socket);
        socket.on('error', () => {});
        socket.once('data', () => {
          socket.write(Buffer.from([5, 0]));
          socket.once('data', () => socket.end(Buffer.from([5, 5, 0, 1, 0, 0, 0, 0, 0, 0])));
        });
      }),
    );
    servers.push(proxy);
    const next = await scriptedProxy(() => 'ok');
    const step = `socks5h://127.0.0.1:${proxy.address().port}`;
    await assert.rejects(via([step, next.url], {}, `http://origin.test:${plainPort}/socks-refused`), /refused/i);
    assert.equal(next.targets.length, 0);
  });
}

const CONNECT_CODES = [
  'ECONNREFUSED',
  'ECONNRESET',
  'ECONNABORTED',
  'EHOSTUNREACH',
  'EHOSTDOWN',
  'ENETUNREACH',
  'ENETDOWN',
  'ENOTFOUND',
  'ETIMEDOUT',
  'EAI_AGAIN',
  'EAI_FAIL',
];
for (const [client, via] of [
  ['http.Agent', viaAgent],
  ['fetch', viaFetch],
]) {
  for (const [scheme, target] of [
    ['http:', () => `http://origin.test:${plainPort}/dead-code`],
    ['https:', () => tlsUrl('/dead-code')],
  ]) {
    bounded(`${client}: each connect error code of a step hands an ${scheme} request on`, async (t) => {
      const lookup = dns.lookup;
      let code;
      let failed;
      t.mock.method(dns, 'lookup', (hostname, options, callback) => {
        if (hostname !== 'dead.test') return lookup(hostname, options, callback);
        failed += 1;
        const cb = typeof options === 'function' ? options : callback;
        process.nextTick(cb, Object.assign(new Error(`getaddrinfo ${code} ${hostname}`), { code, hostname }));
      });
      for (code of CONNECT_CODES) {
        failed = 0;
        const next = await scriptedProxy(() => 'ok');
        const text = await via(['http://dead.test:9', next.url], {}, target());
        assert.match(text, /saw \/dead-code$/, code);
        assert.equal(next.targets.length, 1, code);
        assert.ok(failed > 0, `${code}: the lookup of dead.test went past the mock`);
      }
    });
  }
}

bounded("http.Agent: a SOCKS proxy whose name does not resolve fails with the lookup's code", async (t) => {
  const lookup = dns.lookup;
  let code;
  t.mock.method(dns, 'lookup', (hostname, options, callback) => {
    if (hostname !== 'dead.test') return lookup(hostname, options, callback);
    const cb = typeof options === 'function' ? options : callback;
    process.nextTick(cb, Object.assign(new Error(`getaddrinfo ${code} ${hostname}`), { code, hostname }));
  });
  for (code of ['ENOTFOUND', 'EAI_AGAIN', 'EAI_FAIL']) {
    await assert.rejects(viaAgent(['socks5h://dead.test:1080'], {}, `http://origin.test:${plainPort}/socks-dns`), { code });
  }
});

bounded('http.Agent: a SOCKS proxy refused at every address of its name fails with ECONNREFUSED', async (t) => {
  const closed = await listen(net.createServer());
  const { port } = closed.address();
  await new Promise((resolve) => closed.close(resolve));
  const lookup = dns.lookup;
  t.mock.method(dns, 'lookup', (hostname, options, callback) => {
    if (hostname !== 'dual.test') return lookup(hostname, options, callback);
    const cb = typeof options === 'function' ? options : callback;
    const addresses = [{ address: '127.0.0.1', family: 4 }, { address: '::1', family: 6 }];
    process.nextTick(() => (options?.all ? cb(null, addresses) : cb(null, '127.0.0.1', 4)));
  });
  await assert.rejects(viaAgent([`socks5h://dual.test:${port}`], {}, `http://origin.test:${plainPort}/socks-dual`), (error) => {
    assert.equal(error.code, 'ECONNREFUSED');
    assert.match(error.message, /ECONNREFUSED/);
    return true;
  });
});

test('http.Agent: a SOCKS proxy refused at the first address of its name is reached at the next', { skip: !ipv6 && 'no IPv6 loopback here', timeout: 10_000 }, async (t) => {
  const proxy = await socks5Proxy();
  const dialled = [];
  const v6 = net.createServer((client) => {
    dialled.push(client.localAddress);
    const relay = net.connect(proxy.port, '127.0.0.1', () => {
      client.pipe(relay);
      relay.pipe(client);
    });
    sockets.add(client);
    sockets.add(relay);
    client.on('error', () => relay.destroy());
    relay.on('error', () => client.destroy());
  });
  const closed = await listen(net.createServer());
  const { port } = closed.address();
  await new Promise((resolve) => closed.close(resolve));
  await new Promise((resolve, reject) => v6.once('error', reject).listen(port, '::1', resolve)).catch((error) => {
    t.skip(`port ${port} is not free on ::1: ${error.code}`);
  });
  if (!v6.listening) return;
  servers.push(v6);
  const lookup = dns.lookup;
  t.mock.method(dns, 'lookup', (hostname, options, callback) => {
    if (hostname !== 'dual.test') return lookup(hostname, options, callback);
    const cb = typeof options === 'function' ? options : callback;
    const addresses = [{ address: '127.0.0.1', family: 4 }, { address: '::1', family: 6 }];
    process.nextTick(() => (options?.all ? cb(null, addresses) : cb(null, '127.0.0.1', 4)));
  });
  assert.equal(
    await viaAgent([`socks5h://u:p@dual.test:${port}`], {}, `http://origin.test:${plainPort}/socks-dual-next`),
    'origin saw /socks-dual-next',
  );
  assert.deepEqual(dialled, ['::1']);
});
