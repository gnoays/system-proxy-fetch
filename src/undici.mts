import net from 'node:net';
import tls from 'node:tls';
import { setMaxListeners } from 'node:events';
import { stringify } from 'node:querystring';
import { Agent, Dispatcher, Dispatcher1Wrapper, Pool, Socks5ProxyAgent, buildConnector, errors } from 'undici';
import { answerRounds, basicCredentials, challengesOf, untilStopped, withValidEscapes, type ProxyAuth } from './auth.mjs';
import type { PasswordState } from './core.mjs';
import {
  CONNECT_CODES,
  Inflight,
  closedError,
  Pools,
  Routes,
  checkProxyAuth,
  checkRoutesAlone,
  checkTimeout,
  isConnectError,
  isWebSocket,
  requestUrl,
  schemeOf,
  splitRoutesOptions,
  type RoutesOptions,
} from './core.mjs';
import { initMembers, optionsOf } from './portable.mjs';
import { proxyAuthorizationError } from './request.mjs';
import { openTunnel, proxyAddress, secureTunnel } from './tunnel.mjs';

export { RouteError, Routes } from './core.mjs';
export type { PasswordState, RoutesOptions } from './core.mjs';
export {
  basicAuth,
  negotiateAuth,
  type BasicAuthRequest,
  type BasicCredentials,
  type NegotiateAuthOptions,
  type KerberosClient,
  type KerberosModule,
  type NegotiateMechanism,
  type ProxyAuth,
  type ProxyAuthContext,
  type ProxyAuthSession,
} from './auth.mjs';
export { ProxyTunnelError } from './tunnel.mjs';

type TlsOptions<Refused extends string> = Omit<tls.ConnectionOptions, Refused> & {
  [Key in Refused]?: undefined;
};

export interface SystemProxyDispatcherOptions extends RoutesOptions {
  /** Replaces the watcher, so a `Routes` option beside it throws `ERR_INVALID_ARG_VALUE`.
   * The dispatcher leaves it open; its owner closes it. */
  routes?: Routes;
  /** Answers a proxy's `407` to CONNECT, as `negotiateAuth()` does for Kerberos. Without
   * it a 407 fails the request with `ProxyTunnelError`. A plain `http:` request, which an
   * HTTP proxy forwards without CONNECT, carries the proxy URL's `Basic` credentials, and a
   * 407 to it is the response unless `answerForwarded407` is set. */
  proxyAuth?: ProxyAuth;
  /** Answers a `407` to a plain `http:` request that an HTTP proxy forwards, with
   * `proxyAuth`. The answer need not go on the same connection, so this works with
   * `basicAuth` or `negotiateAuth` with `mechanism: 'kerberos'`, not with NTLM. The answer
   * sends the body again, so an origin that acted on the request acts on it twice. A request
   * whose body is a stream is not answered: its 407 is the response. Default `false`. */
  answerForwarded407?: boolean;
  /** TLS options for the connection to an `https:` proxy. A SOCKS step's connection to its
   * proxy stays plain. `timeout`, `path`, `socketPath` and `socket` throw
   * `ERR_INVALID_ARG_VALUE`. */
  proxyTls?: TlsOptions<'timeout' | 'path' | 'socketPath' | 'socket'>;
  /** TLS options for the connection to the destination through a proxy. A direct step uses
   * Node's default TLS: its `ca` would replace the roots a public destination is checked
   * against. A CA for every connection goes in `NODE_EXTRA_CA_CERTS`, which adds to them.
   * `timeout`, `path`, `socketPath`, `socket`, `session` and `ALPNProtocols` throw
   * `ERR_INVALID_ARG_VALUE`. */
  requestTls?: TlsOptions<'timeout' | 'path' | 'socketPath' | 'socket' | 'session' | 'ALPNProtocols'>;
  /** Milliseconds a connection may take, a CONNECT tunnel's exchange with its proxy (the
   * wait for `proxyAuth`'s answer among it) and the TLS handshake with the destination
   * through it included. Above 0 and finite, at most
   * 2147483647; anything else throws `ERR_INVALID_ARG_VALUE` (undici's own `0` for "no
   * limit" is not taken). Default 10000. A SOCKS step applies it to each part of its
   * connection separately, so the whole can take longer. */
  connectTimeout?: number;
  /** As for undici's `Agent`: connections per destination on a direct or CONNECT step, and
   * per proxy on a forwarded `http:` request, whose destinations share the connections to
   * it. A SOCKS step takes undici's default, as it does for the options below. */
  connections?: number | null;
  /** As for undici's `Agent`, on direct, CONNECT and forwarded steps. */
  pipelining?: number;
  /** As for undici's `Agent`, on direct, CONNECT and forwarded steps. */
  headersTimeout?: number;
  /** As for undici's `Agent`, on direct, CONNECT and forwarded steps. */
  bodyTimeout?: number;
  /** As for undici's `Agent`, on direct, CONNECT and forwarded steps. */
  keepAliveTimeout?: number;
  /** As for undici's `Agent`, on direct, CONNECT and forwarded steps. */
  keepAliveMaxTimeout?: number;
  /** A direct step alone negotiates HTTP/2, for undici's own `fetch` and `request`. The
   * `fetch` built into Node passes the older callbacks, which undici keeps to HTTP/1.1. */
  allowH2?: boolean;
}

const OPTIONS = optionsOf('dispatcher');

const TLS_HINT = 'TLS to a destination through a proxy goes in requestTls, and to an https: proxy in proxyTls';
const HINTS: Record<string, string> = {
  connect: TLS_HINT,
  tls: TLS_HINT,
  headers: 'headers go with each request',
  token: 'credentials go in the proxy URL, or proxyAuth answers a 407',
  auth: 'credentials go in the proxy URL, or proxyAuth answers a 407',
  username: 'credentials go in the proxy URL, or proxyAuth answers a 407',
  password: 'credentials go in the proxy URL, or proxyAuth answers a 407',
  session: 'a session belongs to one destination',
  ALPNProtocols: 'allowH2 picks HTTP/2 on a direct step, and a step through a proxy speaks HTTP/1.1',
};
for (const name of [
  'ca', 'cert', 'key', 'pfx', 'passphrase', 'crl', 'rejectUnauthorized', 'minVersion', 'maxVersion', 'ciphers',
  'sigalgs', 'secureOptions', 'secureProtocol', 'checkServerIdentity', 'honorCipherOrder',
  'servername',
]) {
  HINTS[name] = TLS_HINT;
}

const TLS_REFUSED: Record<string, Record<string, string>> = {
  proxyTls: {
    timeout: 'the limit is connectTimeout',
    path: 'the connection goes to the proxy',
    socketPath: 'the connection goes to the proxy',
    socket: 'the connection goes to the proxy',
  },
  requestTls: {
    timeout: 'the limit is connectTimeout',
    path: 'the connection goes through the proxy',
    socketPath: 'the connection goes through the proxy',
    socket: 'the connection goes through the proxy',
    session: 'a session belongs to one destination',
    ALPNProtocols: 'a step through a proxy speaks HTTP/1.1',
  },
};

const invalid = (message: string) =>
  Object.assign(new TypeError(message), { code: 'ERR_INVALID_ARG_VALUE' });

const isIterableHeaders = (headers: unknown): headers is Iterable<[string, unknown]> => {
  if (typeof headers !== 'object' || headers === null || Array.isArray(headers)) return false;
  if (Object.hasOwn(headers, Symbol.iterator)) return true;
  const prototype = Object.getPrototypeOf(headers);
  return prototype !== null && prototype !== Object.prototype && typeof (headers as Iterable<unknown>)[Symbol.iterator] === 'function';
};

const hasProxyAuthorization = (headers: Dispatcher.DispatchOptions['headers']): boolean => {
  const names = Array.isArray(headers) ? headers.filter((_, i) => i % 2 === 0) : Object.keys(headers ?? {});
  return names.some((name) => String(name).toLowerCase() === 'proxy-authorization');
};

function checkOptions(options: object): void {
  for (const [name, value] of Object.entries(options)) {
    if (value === undefined || OPTIONS.has(name)) continue;
    const hint = Object.hasOwn(HINTS, name) ? HINTS[name] : undefined;
    throw invalid(`SystemProxyDispatcher does not take the ${name} option${hint ? `: ${hint}` : ''}`);
  }
  for (const [option, refused] of Object.entries(TLS_REFUSED)) {
    const tlsOptions = (options as Record<string, unknown>)[option];
    if (typeof tlsOptions !== 'object' || tlsOptions === null) continue;
    for (const [name, value] of Object.entries(tlsOptions)) {
      if (value === undefined || !Object.hasOwn(refused, name)) continue;
      throw invalid(`SystemProxyDispatcher does not take ${option}.${name}: ${refused[name]}`);
    }
  }
}

const SPEAKS = new Set(['http', 'https', 'socks5', 'socks5h']);
const speaks = (scheme: string) => SPEAKS.has(scheme);
const speaksTo = (hostname: string) =>
  hostname.startsWith('[') ? (scheme: string) => !scheme.startsWith('socks') && speaks(scheme) : speaks;
const unbracketed =
  (connect: buildConnector.connector): buildConnector.connector =>
  (options, callback) => {
    const host = options.hostname.replace(/^\[(.*)\]$/, '$1');
    connect({ ...options, hostname: host, host }, callback);
  };

const UNDICI_CONNECT_CODES = new Set([
  ...CONNECT_CODES,
  'UND_ERR_CONNECT_TIMEOUT',
  'UND_ERR_SOCKET',
  'UND_ERR_PRX_CONN',
]);

interface TunnelSettings {
  auth: ProxyAuth | undefined;
  answerForwarded: boolean;
  proxyTls: tls.ConnectionOptions | undefined;
  requestTls: tls.ConnectionOptions | undefined;
  timeout: number;
  /** Aborts on the dispatcher's `destroy()`, closing the tunnels being opened. */
  signal: AbortSignal;
}

function tunnelConnector(
  proxy: URL,
  passwordState: PasswordState | null,
  { auth, proxyTls, requestTls, timeout, signal }: TunnelSettings,
): buildConnector.connector {
  return (options, callback) => {
    const host = options.hostname.replace(/^\[|\]$/g, '');
    const secure = options.protocol === 'https:';
    const port = Number(options.port) || (secure ? 443 : 80);
    const deadline = Date.now() + timeout;
    const handOver = (socket: net.Socket) => {
      socket.on('error', () => {});
      callback(null, socket);
    };
    openTunnel({ proxy, host, port, auth, passwordState, proxyTls, timeout, signal }).then(
      (socket) => {
        if (!secure) {
          handOver(socket);
          return;
        }
        const servername = requestTls?.servername ?? (options.servername || (net.isIP(host) ? undefined : host));
        let session: tls.TLSSocket;
        try {
          session = secureTunnel(socket, { ALPNProtocols: ['http/1.1'], ...requestTls, host, servername });
        } catch (error) {
          callback(error as Error, null);
          return;
        }
        let settled = false;
        const onAbort = () => fail(signal.reason);
        const fail = (error: Error) => {
          if (settled) return;
          settled = true;
          clearTimeout(timer);
          signal.removeEventListener('abort', onAbort);
          session.destroy();
          callback(error, null);
        };
        const timer = setTimeout(
          () => fail(Object.assign(new Error(`the connection took longer than ${timeout} ms`), { code: 'ETIMEDOUT' })),
          Math.max(0, deadline - Date.now()),
        );
        if (signal.aborted) onAbort();
        else signal.addEventListener('abort', onAbort, { once: true });
        session.once('error', fail);
        session.once('secureConnect', () => {
          if (settled) return;
          settled = true;
          clearTimeout(timer);
          signal.removeEventListener('abort', onAbort);
          session.off('error', fail);
          handOver(session);
        });
      },
      (error) => callback(error, null),
    );
  };
}

type Socks5Dialer = Socks5ProxyAgent & {
  createSocks5Connection(host: string, port: number): Promise<net.Socket>;
};

function socksConnector(proxy: string, { requestTls, timeout, signal }: TunnelSettings): buildConnector.connector {
  const dialer = new Socks5ProxyAgent(proxy, {
    connectTimeout: timeout,
    connect: unbracketed(buildConnector({ timeout })),
  }) as Socks5Dialer;
  if (typeof dialer.createSocks5Connection !== 'function') {
    const error = Object.assign(
      new Error('this undici has no Socks5ProxyAgent.createSocks5Connection, which a SOCKS step needs'),
      { code: 'ERR_UNDICI_UNSUPPORTED' },
    );
    return (_options, callback) => callback(error, null);
  }
  return (options, callback) => {
    const host = options.hostname.replace(/^\[|\]$/g, '');
    const secure = options.protocol === 'https:';
    const port = Number(options.port) || (secure ? 443 : 80);
    dialer.createSocks5Connection(host, port).then(
      (socket) => {
        if (signal.aborted) {
          socket.destroy();
          callback(signal.reason, null);
          return;
        }
        if (!secure) {
          callback(null, socket);
          return;
        }
        let session: tls.TLSSocket;
        try {
          session = tls.connect({
            ...requestTls,
            socket,
            host,
            servername: requestTls?.servername ?? (options.servername || (net.isIP(host) ? undefined : host)),
          });
        } catch (error) {
          socket.destroy();
          callback(error as Error, null);
          return;
        }
        const onAbort = () => settle(signal.reason);
        const settle = (error: Error | null) => {
          clearTimeout(timer);
          signal.removeEventListener('abort', onAbort);
          session.off('error', settle);
          session.off('secureConnect', connected);
          if (error === null) {
            callback(null, session);
            return;
          }
          session.destroy();
          callback(error, null);
        };
        const connected = () => settle(null);
        const timer = setTimeout(
          () => settle(new errors.ConnectTimeoutError(`Connect Timeout Error (attempted address: ${host}:${port}, timeout: ${timeout}ms)`)),
          timeout,
        );
        signal.addEventListener('abort', onAbort, { once: true });
        session.once('error', settle);
        session.once('secureConnect', connected);
      },
      (error) => callback(error, null),
    );
  };
}

const MAX_HELD = 1024 * 1024;

function flatHeaders(headers: Dispatcher.DispatchOptions['headers']): unknown[] {
  if (Array.isArray(headers)) return [...headers];
  return Object.entries(headers ?? {}).flat();
}

function forwarded(opts: Dispatcher.DispatchOptions, credentials: string | undefined): Dispatcher.DispatchOptions {
  const origin = new URL(String(opts.origin));
  const headers = flatHeaders(opts.headers);
  const hasHost = headers.some((name, i) => i % 2 === 0 && String(name).toLowerCase() === 'host' && headers[i + 1] !== undefined);
  if (!hasHost) headers.push('host', origin.host);
  if (credentials !== undefined) headers.push('proxy-authorization', credentials);
  return { ...opts, path: requestUrl(origin.origin, opts.path ?? '/'), headers: headers as string[] };
}

const replayable = (body: unknown): boolean =>
  body == null || typeof body === 'string' || ArrayBuffer.isView(body) || body instanceof ArrayBuffer;

interface Answering {
  auth: ProxyAuth;
  proxy: URL;
  passwordState: PasswordState | null;
}

function forwardProxy(
  step: string,
  passwordState: PasswordState | null,
  settings: TunnelSettings,
  options: Record<string, unknown>,
  lease: () => () => void,
): Dispatcher {
  const proxy = new URL(step);
  const credentials = basicCredentials(proxy, passwordState);
  const connectHttp1 = buildConnector({ timeout: settings.timeout, ...settings.proxyTls, allowH2: false } as buildConnector.BuildOptions);
  const { host: proxyHost } = proxyAddress(proxy);
  const connect: buildConnector.connector =
    proxy.protocol === 'https:'
      ? (options, callback) =>
        connectHttp1({ ...options, servername: settings.proxyTls?.servername ?? (net.isIP(proxyHost) ? undefined : proxyHost) }, (error, socket) =>
          (error as { code?: string } | null)?.code === 'ERR_TLS_CERT_ALTNAME_INVALID'
            ? callback(new errors.SecureProxyConnectionError(error!), null)
            : callback(error, socket as any),
        )
      : connectHttp1;
  const answering = settings.auth && settings.answerForwarded && { auth: settings.auth, proxy, passwordState };
  const servername = proxy.protocol === 'https:' ? proxyHost : undefined;
  return new Pool(proxy.origin, { ...options, connect }).compose((dispatch) => (given, handler) => {
    const own = initMembers(given);
    const opts = servername === undefined ? own : { ...own, servername };
    return answering && replayable(opts.body)
      ? answer(dispatch, opts, handler, credentials, answering, lease)
      : dispatch(forwarded(opts, credentials), handler);
  });
}

function answer(
  dispatch: Dispatcher['dispatch'],
  opts: Dispatcher.DispatchOptions,
  handler: Dispatcher.DispatchHandler,
  credentials: string | undefined,
  { auth, proxy, passwordState }: Answering,
  lease: () => () => void,
): boolean {
  const origin = new URL(String(opts.origin));
  const target = `${origin.hostname}:${origin.port || '80'}`;
  const stopped = new AbortController();
  let current: Dispatcher.DispatchController | null = null;
  let done = false;
  let shown: Raw | null = null;
  const controller = relayController(
    () => current,
    (reason) => {
      stopped.abort(reason);
      if (current) current.abort(reason);
      else fail(reason);
    },
    () => shown ?? current,
  );
  const fail = (error: Error) => {
    if (done) return;
    done = true;
    handler.onResponseError?.(controller, error);
  };
  const finish = (trailers: Record<string, string | string[] | undefined>) => {
    done = true;
    try {
      handler.onResponseEnd?.(controller, trailers);
    } catch (error) {
      handler.onResponseError?.(controller, error as Error);
    }
  };

  interface Held {
    statusCode: number;
    headers: Record<string, string | string[] | undefined>;
    statusMessage: string | undefined;
    chunks: Buffer[];
    size: number;
    trailers: Record<string, string | string[] | undefined>;
    rawHeaders?: unknown;
    rawTrailers?: unknown;
  }
  const deliver = (response: Held) => {
    shown = response;
    handler.onResponseStart?.(controller, response.statusCode, response.headers, response.statusMessage);
    for (const chunk of response.chunks) {
      if (done) return;
      handler.onResponseData?.(controller, chunk);
    }
  };
  const send = (sent: string | undefined, last: boolean, first: boolean) =>
    new Promise<Held | null>((resolve) => {
      let held: Held | null = null;
      let begun = false;
      dispatch(forwarded(opts, sent), {
        onRequestStart(taken) {
          begun = true;
          current = taken;
          if (stopped.signal.aborted) taken.abort(stopped.signal.reason);
        },
        onResponseStart(taken, statusCode, headers, statusMessage) {
          if (statusCode < 200) {
            handler.onResponseStart?.(controller, statusCode, headers, statusMessage);
            return;
          }
          if (statusCode === 407 && !last) {
            held = { statusCode, headers, statusMessage, chunks: [], size: 0, trailers: {}, rawHeaders: (taken as Raw).rawHeaders };
            return;
          }
          resolve(null);
          if (controller.paused) taken.pause();
          handler.onResponseStart?.(controller, statusCode, headers, statusMessage);
        },
        onResponseData(taken, chunk) {
          if (!held) {
            handler.onResponseData?.(controller, chunk);
            return;
          }
          held.chunks.push(chunk);
          held.size += chunk.length;
          if (held.size <= MAX_HELD) return;
          const response = held;
          held = null;
          resolve(null);
          if (controller.paused) taken.pause();
          deliver(response);
          shown = null;
        },
        onResponseEnd(taken, trailers) {
          if (held) {
            held.trailers = trailers;
            held.rawTrailers = (taken as Raw).rawTrailers;
            current = null;
            resolve(held);
          } else {
            finish(trailers);
          }
        },
        onResponseError(_, error) {
          if (first && !begun) unwritten.add(error);
          resolve(null);
          fail(error);
        },
        onRequestUpgrade: (_, ...args) => {
          resolve(null);
          const result = handler.onRequestUpgrade?.(controller, ...args);
          done = true;
          return result;
        },
        ...({
          onRequestSent: () => (handler as any).onRequestSent?.(),
          onBodySent: (chunk: unknown) => (handler as any).onBodySent?.(chunk),
          onResponseStarted: () => (handler as any).onResponseStarted?.(),
        } as object),
      });
    });

  const end = lease();
  try {
    handler.onRequestStart?.(controller, null);
  } catch (error) {
    end();
    throw error;
  }
  if (done) {
    end();
    return true;
  }
  let sends = 0;
  (async () => {
    try {
      await answerRounds<void>({
        session: auth.start(proxy, target, { passwordState, signal: stopped.signal, forwarded: true }),
        fallback: () => credentials,
        wait: (waiting) => untilStopped(waiting, stopped.signal),
        send: async (sent, last) => {
          if (stopped.signal.aborted) {
            fail(stopped.signal.reason);
            return { done: undefined };
          }
          const held = await send(sent, last, sends++ === 0);
          if (!held || done) return { done: undefined };
          return {
            challenges: challengesOf([held.headers['proxy-authenticate'] ?? []].flat()),
            sameConnection: false,
            refused: () => {
              if (done) return;
              deliver(held);
              if (!done) finish(held.trailers);
            },
          };
        },
      });
    } catch (error) {
      fail(error as Error);
    }
  })().finally(end);
  return true;
}

interface Raw {
  rawHeaders?: unknown;
  rawTrailers?: unknown;
}

function relayController(
  current: () => Dispatcher.DispatchController | null,
  stop: (reason: Error) => void,
  raw: () => Raw | null = current,
): Dispatcher.DispatchController {
  let aborted = false;
  let reason: Error | null = null;
  let paused = false;
  return {
    get rawHeaders() {
      return raw()?.rawHeaders;
    },
    get rawTrailers() {
      return raw()?.rawTrailers;
    },
    set rawHeaders(value: unknown) {
      const target = raw();
      if (target) target.rawHeaders = value;
    },
    set rawTrailers(value: unknown) {
      const target = raw();
      if (target) target.rawTrailers = value;
    },
    abort(given?: Error) {
      if (aborted) return;
      aborted = true;
      reason = given ?? new errors.RequestAbortedError();
      stop(reason);
    },
    pause: () => {
      paused = true;
      current()?.pause();
    },
    resume: () => {
      paused = false;
      current()?.resume();
    },
    get aborted() {
      return aborted;
    },
    get paused() {
      return paused;
    },
    get reason() {
      return reason;
    },
  } as Dispatcher.DispatchController;
}

const unwritten = new WeakSet<Error>();

function handlerError(handler: any, opts: Dispatcher.DispatchOptions): Error | null {
  const absent = (name: string) => typeof handler[name] !== 'function';
  const upgrade = opts.upgrade || opts.method === 'CONNECT';
  const missing =
    ['onRequestStart', 'onResponseError'].find(absent) ??
    ['onBodySent', 'onRequestSent'].find((name) => handler[name] !== undefined && absent(name)) ??
    (upgrade ? ['onRequestUpgrade'] : ['onResponseStart', 'onResponseData', 'onResponseEnd']).find(absent);
  return missing ? new errors.InvalidArgumentError(`invalid ${missing} method`) : null;
}

interface BodyWatch {
  failed(): { error: unknown } | null;
  stop(): void;
}

function watchBody(body: unknown): BodyWatch {
  type Emitter = { on: Function; pipe: unknown; removeListener: Function; errored?: unknown };
  const stream = body as Partial<Emitter> | null | undefined;
  if (typeof stream?.on !== 'function' || typeof stream.pipe !== 'function') {
    return { failed: () => null, stop: () => {} };
  }
  let failure: { error: unknown } | null = null;
  const record = (error: unknown) => {
    failure ??= { error };
  };
  stream.on('error', record);
  return {
    failed: () => failure ?? (stream.errored ? { error: stream.errored } : null),
    stop: () => stream.removeListener?.('error', record),
  };
}

function attempt(
  handler: any,
  body: BodyWatch,
  retry: (() => void) | null,
  settle: (upgraded?: any) => void,
  started: (controller: Dispatcher.DispatchController, context: unknown) => void,
  over: () => boolean,
): Dispatcher.DispatchHandler {
  let began = false;
  return {
    onRequestStart: (controller: Dispatcher.DispatchController, context: unknown) => {
      began = true;
      return started(controller, context);
    },
    onRequestSent: () => handler.onRequestSent?.(),
    onBodySent: (chunk: unknown) => handler.onBodySent?.(chunk),
    onResponseStarted: () => handler.onResponseStarted?.(),
    onRequestUpgrade: (...args: any[]) => {
      settle(args[3]);
      return handler.onRequestUpgrade?.(...args);
    },
    onResponseStart: (...args: any[]) => handler.onResponseStart?.(...args),
    onResponseData: (...args: any[]) => handler.onResponseData?.(...args),
    onResponseEnd: (...args: any[]) => {
      settle();
      return handler.onResponseEnd?.(...args);
    },
    onResponseError: (controller: any, error: Error) => {
      if (over()) return settle();
      if ((!began || unwritten.has(error)) && !body.failed() && retry && isConnectError(error, UNDICI_CONNECT_CODES)) {
        return retry();
      }
      settle();
      return handler.onResponseError?.(controller, error);
    },
  } as Dispatcher.DispatchHandler;
}

export type CloseCallback = (error: Error | null, data: null) => void;

function callBack(promise: Promise<void>, callback?: CloseCallback): Promise<void> | undefined {
  if (typeof callback !== 'function') return promise;
  promise.then(
    () => callback(null, null),
    (error) => callback(error, null),
  );
  return undefined;
}

/**
 * Routes each request by the OS proxy settings layered with `*_proxy`. Pass it as
 * `fetch(url, { dispatcher })` or to `setGlobalDispatcher`. It speaks `http`, `https`,
 * `socks5` and `socks5h` proxies; a SOCKS step sends a destination's name to the proxy,
 * and a route to an IPv6 address leaves its SOCKS steps out. A request's own
 * `Proxy-Authorization` header fails it with `ERR_INVALID_ARG_VALUE`. A SOCKS step fails with
 * `ERR_UNDICI_UNSUPPORTED` on an undici whose `Socks5ProxyAgent` lacks the internal
 * `createSocks5Connection` it relies on.
 * The `Routes` options go to the watcher; an option `SystemProxyDispatcherOptions` does not
 * list throws `ERR_INVALID_ARG_VALUE`. `close()` refuses later requests and settles once the
 * requests already taken have finished, their bodies read or cancelled; `destroy()` ends
 * them. Both also take undici's callback forms. A `fetch` aborted before undici starts its
 * request rejects at once, and the connection being opened runs on until it finishes or
 * reaches `connectTimeout`. Composed under undici's `interceptors.dns`,
 * it sees the IP address in place of the host name, and so do PAC and `no_proxy`.
 */
export class SystemProxyDispatcher extends Dispatcher {
  #routes: Routes;
  #ownsRoutes: boolean;
  #options: Record<string, unknown>;
  #tunnel: TunnelSettings;
  #agents = new Pools<Dispatcher>({
    idle: (agent) => {
      agent.close().catch(() => {}).finally(() => this.#agents.release(agent));
    },
  });
  #legacy: Dispatcher | null = null;
  #closed = false;
  #destroyed = false;
  #inflight = new Inflight();
  #started = new Set<Dispatcher.DispatchController>();
  #aborting = new AbortController();
  #closing: Promise<void> | null = null;

  constructor(options: SystemProxyDispatcherOptions = {}) {
    super();
    options = { ...options };
    checkOptions(options);
    const [routesOptions, { routes, proxyAuth, answerForwarded407, proxyTls, requestTls, connectTimeout, ...agentOptions }] =
      splitRoutesOptions(options);
    checkRoutesAlone(routes, routesOptions);
    checkProxyAuth(proxyAuth);
    const timeout = checkTimeout('connectTimeout', connectTimeout ?? 10_000);
    this.#ownsRoutes = !routes;
    this.#routes = routes ?? new Routes(routesOptions);
    this.#tunnel = { auth: proxyAuth, answerForwarded: answerForwarded407 === true, proxyTls, requestTls, timeout, signal: this.#aborting.signal };
    this.#options = { ...agentOptions, connectTimeout: this.#tunnel.timeout };
    setMaxListeners(0, this.#aborting.signal);
    this.close = this.close.bind(this) as this['close'];
    this.destroy = this.destroy.bind(this) as this['destroy'];
  }

  /** The last failed re-read of the settings, while the snapshot before it is in use. A
   * re-read that succeeds with the same settings leaves it set: the next change clears it. */
  get watchError(): Error | null {
    return this.#routes.error;
  }

  #agent(step: string, generation: number, tunnel: boolean): Dispatcher {
    this.#agents.rotate(generation);
    const http = step !== 'direct' && !schemeOf(step).startsWith('socks5');
    const key = http ? `${tunnel ? 'tunnel' : 'forward'}:${step}` : step;
    return this.#agents.get(key, () => {
      if (step === 'direct') return new Agent(this.#options);
      if (!http) return new Agent({ connect: socksConnector(withValidEscapes(step).replace(/^socks5h:/i, 'socks5:'), this.#tunnel) });
      const passwordState = this.#routes.passwordState?.(step) ?? null;
      if (tunnel) return new Agent({ ...this.#options, connect: tunnelConnector(new URL(step), passwordState, this.#tunnel) });
      const agent: Dispatcher = forwardProxy(step, passwordState, this.#tunnel, this.#options, () => this.#agents.lease(agent));
      return agent;
    });
  }

  dispatch(opts: Dispatcher.DispatchOptions, handler: any): boolean {
    if (!handler.onResponseStart && !handler.onRequestStart) {
      if (handler.onResponseError || handler.onResponseData || handler.onResponseEnd) {
        const error = new errors.InvalidArgumentError('invalid onRequestStart method');
        if (typeof handler.onResponseError !== 'function') throw error;
        handler.onResponseError(null, error);
        return true;
      }
      this.#legacy ??= new Dispatcher1Wrapper(this);
      return this.#legacy.dispatch(opts, handler);
    }
    if (this.#closed) {
      handler.onResponseError?.(null, closedError('dispatcher'));
      return true;
    }
    const invalid = handlerError(handler, opts);
    if (invalid) {
      if (typeof handler.onResponseError !== 'function') throw invalid;
      handler.onResponseError(null, invalid);
      return true;
    }
    let url: string;
    let hostname: string;
    try {
      const origin = new URL(String(opts.origin));
      if (isWebSocket(opts.upgrade)) origin.protocol = origin.protocol === 'https:' ? 'wss:' : 'ws:';
      const query = opts.query && !/[?#]/.test(opts.path) ? stringify(opts.query) : '';
      url = requestUrl(origin.origin, query ? `${opts.path}?${query}` : opts.path);
      hostname = origin.hostname;
      if (isIterableHeaders(opts.headers)) {
        const pairs: unknown[] = [...opts.headers];
        if (!pairs.every((pair) => Array.isArray(pair) && pair.length === 2)) {
          throw new errors.InvalidArgumentError('headers must be in key-value pair format');
        }
        opts = { ...initMembers(opts), headers: pairs.flat() as string[] };
      }
      if (hasProxyAuthorization(opts.headers)) throw proxyAuthorizationError();
    } catch (error) {
      handler.onResponseError?.(null, error as Error);
      return true;
    }
    const end = this.#inflight.begin();
    const body = watchBody(opts.body);
    let settled = false;
    let controller: Dispatcher.DispatchController | null = null;
    const settle = () => {
      if (settled) return;
      settled = true;
      body.stop();
      if (controller) this.#started.delete(controller);
      end();
    };
    let told = false;
    let failed = false;
    const relay = relayController(
      () => controller,
      (reason) => (controller ? controller.abort(reason) : fail(reason)),
    );
    const started = (taken: Dispatcher.DispatchController, context: unknown) => {
      if (controller) this.#started.delete(controller);
      controller = taken;
      if (!settled) this.#started.add(taken);
      if (relay.aborted) taken.abort(relay.reason!);
      else if (relay.paused) taken.pause();
      if (told) return;
      told = true;
      return handler.onRequestStart?.(relay, context);
    };
    const fail = (error: Error) => {
      if (failed) return;
      failed = true;
      settle();
      handler.onResponseError?.(null, error);
    };
    const handOn = () => {
      if (controller) this.#started.delete(controller);
      controller = null;
    };
    const over = () => failed;
    untilStopped(this.#routes.resolve(url, speaksTo(hostname)), this.#aborting.signal).then(
      ({ steps, generation }) => this.#attempt(steps, 0, opts, body, handler, generation, settle, started, fail, handOn, over),
      (error) => fail(this.#destroyed ? this.#aborting.signal.reason : error),
    );
    return true;
  }

  #attempt(
    steps: string[],
    index: number,
    opts: Dispatcher.DispatchOptions,
    body: BodyWatch,
    handler: any,
    generation: number,
    settle: () => void,
    started: (controller: Dispatcher.DispatchController, context: unknown) => void,
    fail: (error: Error) => void,
    handOn: () => void,
    over: () => boolean,
  ): void {
    if (this.#destroyed) {
      fail(this.#aborting.signal.reason);
      return;
    }
    const failure = body.failed();
    if (failure) {
      fail(failure.error as Error);
      return;
    }
    let release = () => {};
    const retry =
      index === steps.length - 1
        ? null
        : () => {
          release();
          handOn();
          this.#attempt(steps, index + 1, opts, body, handler, generation, settle, started, fail, handOn, over);
        };
    try {
      const tunnel =
        new URL(String(opts.origin)).protocol !== 'http:' || isWebSocket(opts.upgrade) || opts.method === 'CONNECT';
      const agent = this.#agent(steps[index], generation, tunnel);
      release = this.#agents.lease(agent);
      const settled = (upgraded?: { destroyed: boolean; once(event: 'close', listener: () => void): unknown }) => {
        if (upgraded && !upgraded.destroyed) upgraded.once('close', release);
        else release();
        settle();
      };
      agent.dispatch(opts, attempt(handler, body, retry, settled, started, over));
    } catch (error) {
      release();
      fail(error as Error);
    }
  }

  close(): Promise<void>;
  close(callback: CloseCallback): void;
  close(callback?: CloseCallback): Promise<void> | void {
    this.#closing ??= this.#shutdown();
    return callBack(this.#closing, callback);
  }

  async #shutdown(): Promise<void> {
    this.#closed = true;
    if (this.#inflight.busy) await this.#inflight.drained();
    if (this.#destroyed) return;
    if (this.#ownsRoutes) this.#routes.close();
    const ended = (error: { code?: unknown }) => {
      if (error?.code !== 'UND_ERR_DESTROYED') throw error;
    };
    await Promise.all(this.#agents.take().map((agent) => agent.close().catch(ended)));
  }

  destroy(): Promise<void>;
  destroy(error: Error | null): Promise<void>;
  destroy(callback: CloseCallback): void;
  destroy(error: Error | null, callback: CloseCallback): void;
  destroy(error?: Error | null | CloseCallback, callback?: CloseCallback): Promise<void> | void {
    if (typeof error === 'function') {
      callback = error;
      error = null;
    }
    this.#closed = true;
    this.#destroyed = true;
    if (this.#ownsRoutes) this.#routes.close();
    const agents = this.#agents.take();
    const reason = error ?? closedError('dispatcher');
    this.#aborting.abort(reason);
    for (const controller of [...this.#started]) controller.abort(reason);
    this.#started.clear();
    const done = Promise.all(agents.map((agent) => agent.destroy(reason))).then(() => { });
    return callBack(done, callback);
  }
}
