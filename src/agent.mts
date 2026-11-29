import dns from 'node:dns';
import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import tls from 'node:tls';
import type { Duplex } from 'node:stream';
import { EventEmitter, once } from 'node:events';
import { Agent, type AgentConnectOpts } from 'agent-base';
import { SocksProxyAgent } from 'socks-proxy-agent';
import { basicCredentials, withValidEscapes, type ProxyAuth } from './auth.mjs';
import { othersOf } from './portable.mjs';
import {
  Pools,
  Routes,
  answeredFailures,
  closedError,
  checkProxyAuth,
  checkRoutesAlone,
  checkTimeout,
  isConnectError,
  isWebSocket,
  requestUrl,
  schemeOf,
  splitRoutesOptions,
  type PasswordState,
  type RoutesOptions,
} from './core.mjs';
import {
  hasProxyAuthorization,
  proxyAuthorizationError,
  restoreRequest,
  rewriteHeader,
  saveRequest,
  untilSocket,
  upgradeHeader,
  type SavedRequest,
} from './request.mjs';
import { dialProxy, openTunnel, proxySocketOptions, secureTunnel, type ProxySocketOptions } from './tunnel.mjs';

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

/** The `Routes` options, this package's own, and the rest of `https.Agent`'s, which go to
 * each step's agent. */
export interface SystemProxyAgentOptions extends RoutesOptions, https.AgentOptions {
  /** Replaces the watcher, so a `Routes` option beside it throws `ERR_INVALID_ARG_VALUE`.
   * The agent leaves it open; its owner closes it. */
  routes?: Routes;
  /** Milliseconds each connection to a step before the last may take. The time includes
   * the TLS handshake with the destination and a SOCKS step's probe. Past it the request
   * goes to the next step. The last step has no limit of its own, as with Node's own agent,
   * except that a SOCKS step's handshake fails after 30 s on any step, a longer
   * `connectTimeout` included. A request's `timeout`, or else the agent's, emits `'timeout'`
   * while it connects, and destroying the request closes the connection being opened, except
   * a SOCKS step's handshake, which runs to its end or its 30 s. Above 0 and finite, at most
   * 2147483647; anything else throws `ERR_INVALID_ARG_VALUE`. Default 10000. */
  connectTimeout?: number;
  /** Pools each step's connections; an idle one closes after 5 s, or after the agent's
   * `timeout` where that is shorter. Default true. */
  keepAlive?: boolean;
  /** Anything but `Infinity` throws `ERR_INVALID_ARG_VALUE`. */
  maxSockets?: number;
  /** Anything but `Infinity` throws `ERR_INVALID_ARG_VALUE`. */
  maxTotalSockets?: number;
  /** Node's own proxy variables. Anything but `undefined` or `null` throws
   * `ERR_INVALID_ARG_VALUE`: the route reads the environment, through `env`. */
  proxyEnv?: null;
  /** Answers a proxy's `407` to CONNECT, as `negotiateAuth()` does for Kerberos. Without
   * it a 407 fails the request with `ProxyTunnelError`. A plain `http:` request, which an
   * HTTP proxy forwards without CONNECT, carries the proxy URL's `Basic` credentials, and a
   * 407 to it comes back as its response. To answer that 407 too (a proxy that takes only
   * Kerberos), use `SystemProxyDispatcher` with `answerForwarded407`. */
  proxyAuth?: ProxyAuth;
  /** TLS options for the connection to an `https:` proxy alone: a `ca` here trusts the
   * proxy without replacing the destination's trust. Without it, the proxy gets the agent's
   * own TLS options except those that name the destination or identify the client.
   * `path` and `socket` throw `ERR_INVALID_ARG_VALUE`: they would take the connection from
   * the proxy. */
  proxyTls?: Omit<tls.ConnectionOptions, 'path' | 'socket'> & { path?: undefined; socket?: undefined };
  /** The SOCKS client's options for its connection to a SOCKS proxy, over the agent's own
   * socket options. */
  socketOptions?: Omit<net.TcpNetConnectOpts, 'host' | 'port'>;
}

type Options = Record<string, unknown> & http.AgentOptions;

const OTHER_OPTIONS = othersOf('agent');

const SPEAKS = new Set(['http', 'https', 'socks', 'socks4', 'socks4a', 'socks5', 'socks5h']);
const speaks = (scheme: string) => SPEAKS.has(scheme);
const speaksTo = (host: string) =>
  net.isIPv6(host) ? (scheme: string) => !scheme.startsWith('socks4') && speaks(scheme) : speaks;


const abortedError = () => Object.assign(new Error('socket hang up'), { code: 'ECONNRESET' });

const timeoutError = (ms: number) =>
  Object.assign(new Error(`the connection took longer than ${ms} ms`), { code: 'ETIMEDOUT' });

function bounded<T>(connecting: Promise<T>, ms: number, cancel = () => { }, limit = ms): Promise<T> {
  let timer: NodeJS.Timeout | undefined;
  let late = false;
  const timeout = new Promise<never>((_, reject) => {
    timer = setTimeout(() => {
      late = true;
      cancel();
      reject(timeoutError(limit));
    }, ms);
  });
  connecting.then(
    (socket) => late && (socket as { destroy?: () => void }).destroy?.(),
    () => { },
  );
  return Promise.race([connecting, timeout]).finally(() => clearTimeout(timer));
}

function connected<S extends net.Socket>(socket: S): Promise<S> {
  return once(socket, socket instanceof tls.TLSSocket ? 'secureConnect' : 'connect').then(
    () => socket,
    (error) => {
      socket.destroy();
      throw error;
    },
  );
}

function dial(socket: net.Socket, ms: number): Promise<net.Socket> {
  return bounded(connected(socket), ms, () => socket.destroy());
}

const IDLE_MS = 5000;

type AgentClass = new (...args: any[]) => http.Agent;

function pooled<T extends AgentClass>(Base: T) {
  return class extends Base {
    keepSocketAlive(socket: Duplex): boolean {
      const keep = super.keepSocketAlive(socket) as unknown as boolean;
      const timeout = (socket as net.Socket).timeout;
      if (keep && (!timeout || timeout > IDLE_MS)) (socket as net.Socket).setTimeout(IDLE_MS);
      return keep;
    }

    reuseSocket(socket: Duplex, req: http.ClientRequest): void {
      super.reuseSocket(socket, req);
      (socket as net.Socket).setTimeout((this as unknown as { options: http.AgentOptions }).options.timeout ?? 0);
    }
  };
}

const PooledHttpAgent = pooled(http.Agent);
const PooledHttpsAgent = pooled(https.Agent);

interface Plan {
  index: number;
  saved: SavedRequest;
  connectTimeout: number;
  readonly last: boolean;
  next(): http.Agent;
  probe(): Promise<net.Socket>;
}

const plans = new WeakMap<http.ClientRequest, Plan>();

function stepTimeout(req: http.ClientRequest): number | undefined {
  const plan = plans.get(req);
  return plan && !plan.last ? plan.connectTimeout : undefined;
}

const aborts = new WeakMap<http.ClientRequest, AbortSignal>();

function closeOnAbort(req: http.ClientRequest, socket: net.Socket): void {
  const signal = aborts.get(req);
  if (!signal) return;
  const close = () => {
    socket.on('error', () => {});
    socket.destroy(signal.reason);
  };
  if (signal.aborted) {
    close();
    return;
  }
  signal.addEventListener('abort', close, { once: true });
  socket.once('close', () => signal.removeEventListener('abort', close));
  req.once('socket', () => signal.removeEventListener('abort', close));
}

function abortable<T>(connecting: Promise<T>, signal: AbortSignal | undefined): Promise<T> {
  if (!signal) return connecting;
  let late = false;
  let onAbort = () => { };
  const aborted = new Promise<never>((_, reject) => {
    onAbort = () => {
      late = true;
      reject(signal.reason);
    };
    if (signal.aborted) onAbort();
    else signal.addEventListener('abort', onAbort, { once: true });
  });
  connecting.then(
    (socket) => late && (socket as { destroy?: () => void }).destroy?.(),
    () => { },
  );
  return Promise.race([connecting, aborted]).finally(() => signal.removeEventListener('abort', onAbort));
}

type StepBase = new (...args: any[]) => Agent & {
  connect(req: http.ClientRequest, opts: AgentConnectOpts): Promise<Duplex | http.Agent> | Duplex | http.Agent;
};

function stepAgent<T extends StepBase>(Base: T) {
  return class extends Base {
    async connect(req: http.ClientRequest, opts: AgentConnectOpts): Promise<Duplex | http.Agent> {
      const taken = await this.#connect(req, opts);
      const timeout = (this as unknown as { options: http.AgentOptions }).options.timeout;
      if (timeout && taken instanceof net.Socket && !taken.timeout) taken.setTimeout(timeout);
      return taken;
    }

    async #connect(req: http.ClientRequest, opts: AgentConnectOpts): Promise<Duplex | http.Agent> {
      const plan = plans.get(req);
      const signal = aborts.get(req);
      if (!plan || plan.last) return abortable(Promise.resolve(super.connect(req, opts)), signal);
      const started = Date.now();
      try {
        const socks = this instanceof SocksProxyAgent;
        if (socks) await abortable(plan.probe(), signal);
        let cancelled = false;
        let socket: Duplex | undefined;
        let connecting = Promise.resolve(super.connect(req, opts));
        if (socks) {
          connecting = connecting.then((taken): Duplex | http.Agent | Promise<Duplex> => {
            if (!(taken instanceof tls.TLSSocket)) return taken;
            socket = taken;
            closeOnAbort(req, taken);
            if (cancelled) taken.destroy();
            return connected(taken);
          });
        }
        const cancel = () => {
          cancelled = true;
          socket?.destroy();
        };
        if (this instanceof TunnelAgent) return await abortable(connecting, signal);
        const left = Math.max(0, started + plan.connectTimeout - Date.now());
        return await bounded(abortable(connecting, signal), left, cancel, plan.connectTimeout);
      } catch (error) {
        if (!isConnectError(error) || req.destroyed) throw error;
        restoreRequest(req, plan.saved);
        return plan.next();
      }
    }
  };
}

class TlsSessions {
  readonly #sessions = new Map<string, Buffer>();
  readonly #max: number;

  constructor(max: number | undefined) {
    this.#max = max ?? 100;
  }

  options(key: string): { session?: Buffer } {
    const session = this.#sessions.get(key);
    return session === undefined ? {} : { session };
  }

  watch(key: string, socket: tls.TLSSocket): void {
    socket.on('session', (session: Buffer) => {
      if (this.#max <= 0) return;
      this.#sessions.delete(key);
      this.#sessions.set(key, session);
      if (this.#sessions.size > this.#max) this.#sessions.delete(this.#sessions.keys().next().value!);
    });
    socket.once('close', (hadError: boolean) => {
      if (hadError) this.#sessions.delete(key);
    });
  }
}

const sessionsOf = (agent: Agent) => new TlsSessions((agent as unknown as https.Agent).options.maxCachedSessions);

class PlainAgent extends Agent {
  readonly #sessions = sessionsOf(this);

  connect(req: http.ClientRequest, opts: AgentConnectOpts): Promise<net.Socket> {
    const { path, ...connectOpts } = opts as AgentConnectOpts & { path?: string };
    let socket: net.Socket;
    if (opts.secureEndpoint) {
      const key = this.getName(opts);
      const secure = tls.connect({
        ...this.#sessions.options(key),
        ...(connectOpts as tls.ConnectionOptions),
        servername: opts.servername ?? (net.isIP(opts.host ?? '') ? undefined : opts.host),
      });
      this.#sessions.watch(key, secure);
      socket = secure;
    } else {
      socket = net.connect(connectOpts as net.NetConnectOpts);
    }
    closeOnAbort(req, socket);
    const timeout = stepTimeout(req);
    return timeout === undefined ? connected(socket) : dial(socket, timeout);
  }
}

const DirectAgent = stepAgent(pooled(PlainAgent));

interface TunnelSettings {
  auth: ProxyAuth | undefined;
  proxyTls: tls.ConnectionOptions;
  socket: ProxySocketOptions;
}

function proxiedHost(opts: AgentConnectOpts): string {
  const given = opts.host ?? 'localhost';
  const unbracketed = /^\[(.*)\]$/.exec(given)?.[1];
  const literal = unbracketed !== undefined && net.isIPv6(unbracketed) ? unbracketed : given;
  const host = net.isIPv6(literal) ? literal.replace(/%.*$/, '') : literal;
  if (/[\x00-\x20\x7f]/.test(host)) {
    throw Object.assign(new TypeError(`invalid character in the host ${JSON.stringify(host)}`), {
      code: 'ERR_INVALID_CHAR',
    });
  }
  if (!net.isIPv6(host) && (/[#?/\\@:%[\]]/.test(host) || !URL.canParse(`http://${host}`))) {
    throw Object.assign(new TypeError(`the host ${JSON.stringify(host)} is not a host name or address`), {
      code: 'ERR_INVALID_ARG_VALUE',
    });
  }
  return host;
}

function destination(opts: AgentConnectOpts, protocol: string): string {
  const host = proxiedHost(opts);
  const fallback = opts.secureEndpoint ? 443 : 80;
  const port = Number(opts.port) || fallback;
  return `${protocol}//${net.isIPv6(host) ? `[${host}]` : host}${port === fallback ? '' : `:${port}`}`;
}

function checkPort(port: unknown): void {
  if (port === undefined || port === null || port === '') return;
  const value = typeof port === 'number' || (typeof port === 'string' && port.trim() !== '') ? Number(port) : NaN;
  if (value === value >>> 0 && value <= 0xffff) return;
  throw Object.assign(new RangeError(`Port should be >= 0 and < 65536. Received ${String(port)}.`), {
    code: 'ERR_SOCKET_BAD_PORT',
  });
}

class ForwardAgent extends Agent {
  readonly #proxy: URL;
  readonly #credentials: string | undefined;
  readonly #tunnel: TunnelSettings;

  constructor(proxy: string, options: Options, tunnel: TunnelSettings, passwordState: PasswordState | null) {
    super(options);
    this.#proxy = new URL(proxy);
    this.#credentials = basicCredentials(this.#proxy, passwordState);
    this.#tunnel = tunnel;
  }

  addRequest(req: http.ClientRequest, opts: AgentConnectOpts): void {
    rewriteHeader(req, () => {
      req.path = requestUrl(destination(opts, 'http:'), req.path);
      if (this.#credentials) req.setHeader('Proxy-Authorization', this.#credentials);
      req.setHeader('Proxy-Connection', this.keepAlive ? 'Keep-Alive' : 'close');
    });
    (http.Agent.prototype as any).addRequest.call(this, req, opts);
  }

  connect(req: http.ClientRequest): Promise<net.Socket> {
    const timeout = stepTimeout(req);
    let socket: net.Socket | undefined;
    const opened = (dialled: net.Socket) => {
      socket = dialled;
      closeOnAbort(req, dialled);
    };
    const dialing = dialProxy(this.#proxy, this.#tunnel.proxyTls, opened, this.#tunnel.socket);
    return timeout === undefined ? dialing : bounded(dialing, timeout, () => socket?.destroy());
  }
}

class TunnelAgent extends Agent {
  readonly #proxy: URL;
  readonly #auth: ProxyAuth | undefined;
  readonly #passwordState: PasswordState | null;
  readonly #tunnel: TunnelSettings;
  readonly #sessions = sessionsOf(this);

  constructor(proxy: string, options: Options, tunnel: TunnelSettings, passwordState: PasswordState | null) {
    super(options);
    this.#proxy = new URL(proxy);
    this.#auth = tunnel.auth;
    this.#passwordState = passwordState;
    this.#tunnel = tunnel;
  }

  async connect(req: http.ClientRequest, opts: AgentConnectOpts): Promise<net.Socket> {
    const host = proxiedHost(opts);
    const port = Number(opts.port) || (opts.secureEndpoint ? 443 : 80);
    const started = Date.now();
    const timeout = stepTimeout(req);
    const socket = await openTunnel({
      proxy: this.#proxy,
      host,
      port,
      auth: this.#auth,
      passwordState: this.#passwordState,
      proxyTls: this.#tunnel.proxyTls,
      socketOptions: this.#tunnel.socket,
      timeout,
      signal: aborts.get(req),
    });
    const resumeOnSocket = () => req.once('socket', (taken: net.Socket) => setImmediate(() => taken.resume()));
    if (!opts.secureEndpoint) {
      resumeOnSocket();
      return socket;
    }
    const { path, host: _, port: __, ...options } = opts as AgentConnectOpts & { path?: string };
    const key = this.getName(opts);
    const secure = secureTunnel(socket, {
      ...this.#sessions.options(key),
      ...(options as tls.ConnectionOptions),
      host,
      servername: opts.servername ?? (net.isIP(host) ? undefined : host),
    });
    this.#sessions.watch(key, secure);
    closeOnAbort(req, secure);
    let timer: NodeJS.Timeout | undefined;
    try {
      await Promise.race([
        once(secure, 'secureConnect'),
        new Promise<never>((_, reject) => {
          if (timeout !== undefined) {
            timer = setTimeout(() => reject(timeoutError(timeout)), Math.max(0, started + timeout - Date.now()));
          }
        }),
      ]);
    } catch (error) {
      secure.destroy();
      throw error;
    } finally {
      clearTimeout(timer);
    }
    resumeOnSocket();
    return secure;
  }
}

function socksFailure(error: unknown): never {
  if (error instanceof Error && (error as { code?: unknown }).code === undefined) {
    if (error.message === '') {
      error.message = 'connect ECONNREFUSED: no address of the SOCKS proxy accepted the connection';
    }
    const code =
      error.message === 'Socket closed'
        ? 'ECONNRESET'
        : error.message === 'Proxy connection timed out'
          ? 'ETIMEDOUT'
          : /^(?:read|write|connect|getaddrinfo) (E[A-Z_]+)\b/.exec(error.message)?.[1];
    if (code) Object.assign(error, { code });
  }
  throw error;
}

function proxyRelay(req: http.ClientRequest): http.ClientRequest {
  const index = plans.get(req)?.index;
  return new EventEmitter().on('proxy', (event) => {
    if (!req.destroyed && plans.get(req)?.index === index) req.emit('proxy', event);
  }) as unknown as http.ClientRequest;
}

const StepForwardAgent = stepAgent(pooled(ForwardAgent));
const StepTunnelAgent = stepAgent(pooled(TunnelAgent));
class SocksStepAgent extends SocksProxyAgent {
  readonly #sessions = sessionsOf(this);

  constructor(...args: ConstructorParameters<typeof SocksProxyAgent>) {
    super(...args);
    this.timeout = null;
    this.proxy.host = this.proxy.host?.replace(/^\[(.*)\]$/, '$1');
    const shown = new URL(this.proxyUrl);
    if (shown.username) shown.username = '***';
    if (shown.password) shown.password = '***';
    (this as { proxyUrl: string }).proxyUrl = shown.href;
  }

  override async connect(req: http.ClientRequest, opts: AgentConnectOpts): Promise<net.Socket> {
    const { userId, password } = this.proxy;
    if (this.proxy.type === 5 && [userId, password].some((value) => Buffer.byteLength(value ?? '') > 255)) {
      throw new Error('a SOCKS5 user name or password is over the 255 bytes RFC 1929 allows');
    }
    opts = { ...opts, host: proxiedHost(opts) };
    if (this.shouldLookup) {
      const lookup = opts.lookup ?? dns.lookup;
      const { family: asked, hints } = opts as AgentConnectOpts & { family?: number; hints?: number };
      const family = this.proxy.type === 4 ? 4 : asked;
      opts = {
        ...opts,
        lookup: (host, options, callback) =>
          lookup(host, { ...options, ...(family && { family }), ...(hints && { hints }) }, callback),
      };
    }
    const relay = proxyRelay(req);
    if (!opts.secureEndpoint) return (await super.connect(relay, opts).catch(socksFailure)).setNoDelay(true);
    const host = proxiedHost(opts);
    const socket = (
      await super.connect(relay, { ...opts, secureEndpoint: false } as AgentConnectOpts).catch(socksFailure)
    ).setNoDelay(true);
    const { path, host: _, port: __, ...options } = opts as AgentConnectOpts & { path?: string };
    const key = this.getName(opts);
    let secure: tls.TLSSocket;
    try {
      secure = tls.connect({
        ...this.#sessions.options(key),
        ...(options as tls.ConnectionOptions),
        socket,
        host,
        servername: opts.servername ?? (net.isIP(host) ? undefined : host),
      });
    } catch (error) {
      socket.destroy();
      throw error;
    }
    this.#sessions.watch(key, secure);
    secure.prependListener('error', (error) => {
      if (typeof error === 'object' && error !== null) answeredFailures.add(error);
    });
    secure.once('error', () => {
      socket.destroy();
      secure.destroy();
    });
    return secure;
  }
}

const StepSocksProxyAgent = stepAgent(pooled(SocksStepAgent));

const DESTINATION_TLS = [
  'cert',
  'key',
  'pfx',
  'passphrase',
  'secureContext',
  'pskCallback',
  'privateKeyEngine',
  'privateKeyIdentifier',
  'clientCertEngine',
  'servername',
  'ALPNProtocols',
  'session',
] as const;

function proxyTlsOf(options: Options): tls.ConnectionOptions {
  const kept: Record<string, unknown> = { ...options };
  for (const name of DESTINATION_TLS) delete kept[name];
  delete kept.path;
  delete kept.socket;
  return kept as tls.ConnectionOptions;
}

export interface SystemProxyAgent extends http.Agent {
  /** The last failed re-read of the settings, while the snapshot before it is in use. A
   * re-read that succeeds with the same settings leaves it set: the next change clears it. */
  readonly watchError: Error | null;
  /** Unset unless assigned: the agent takes `http` and `https` requests alike, and
   * `defaultPort` is the calling module's, 80 or 443. */
  protocol?: string;
}

/**
 * An `http.Agent` for `http.request` / `https.request`. A step before the last that cannot
 * connect hands the request to the next one. It speaks `http`, `https`, `socks4`,
 * `socks4a`, `socks5` and `socks5h` proxies, and tunnels a `ws:` upgrade through an HTTP
 * proxy with CONNECT. A `socks4` or `socks5` step looks the destination's name up with the
 * request's `lookup` and sends the proxy the address; `socks4a` and `socks5h` send the name.
 * A request with a `socketPath` goes to that local socket without a route. A
 * `Proxy-Authorization` header set before the request has its route fails it with
 * `ERR_INVALID_ARG_VALUE`; one set later, in a `'socket'` listener say, is sent. The `Routes`
 * options go to the watcher; Node's agent options go to each step's agent, and an option of
 * `SystemProxyDispatcher` or `SystemProxyFetch` throws `ERR_INVALID_ARG_VALUE`. `destroy()`
 * also stops watching.
 */
export function systemProxyAgent(agentOptions: SystemProxyAgentOptions = {}): SystemProxyAgent {
  const [routesOptions, { routes, connectTimeout: givenTimeout, keepAlive = true, proxyAuth, proxyTls, ...rest }] =
    splitRoutesOptions(agentOptions);
  checkRoutesAlone(routes, routesOptions);
  checkProxyAuth(proxyAuth);
  for (const name of ['path', 'socket'] as const) {
    if (proxyTls?.[name] === undefined) continue;
    throw Object.assign(new TypeError(`proxyTls.${name} is not supported: the connection goes to the proxy`), {
      code: 'ERR_INVALID_ARG_VALUE',
    });
  }
  const connectTimeout = checkTimeout('connectTimeout', givenTimeout ?? 10_000);
  const options: Options = { ...rest, keepAlive };
  for (const name of ['maxSockets', 'maxTotalSockets'] as const) {
    if (options[name] !== undefined && options[name] !== Infinity) {
      throw Object.assign(new RangeError(`${name} is not supported: a request handed to the next step would hold its place`), {
        code: 'ERR_INVALID_ARG_VALUE',
      });
    }
  }
  for (const name of OTHER_OPTIONS) {
    if ((options as Record<string, unknown>)[name] === undefined) continue;
    throw Object.assign(new TypeError(`systemProxyAgent does not take the ${name} option, which is SystemProxyDispatcher's or SystemProxyFetch's`), {
      code: 'ERR_INVALID_ARG_VALUE',
    });
  }
  if ((options as { proxyEnv?: unknown }).proxyEnv != null) {
    throw Object.assign(new TypeError('proxyEnv is not supported: give the variables to env, which the route reads'), {
      code: 'ERR_INVALID_ARG_VALUE',
    });
  }
  const source = routes ?? new Routes(routesOptions);
  const tunnel: TunnelSettings = {
    auth: proxyAuth,
    proxyTls: proxyTls ?? proxyTlsOf(options),
    socket: proxySocketOptions(options),
  };
  try {
    return new SystemProxyAgentImpl(options, source, !routes, connectTimeout, tunnel);
  } catch (error) {
    if (!routes) source.close();
    throw error;
  }
}

function calledFromHttps(): boolean {
  const { prepareStackTrace, stackTraceLimit } = Error;
  const holder: { stack?: NodeJS.CallSite[] } = {};
  try {
    Error.prepareStackTrace = callSites;
    Error.stackTraceLimit = 10;
    Error.captureStackTrace(holder, calledFromHttps);
    return holder.stack!.some((site) => site.getFileName() === 'node:https');
  } catch {
    return String(new Error().stack).includes('node:https:');
  } finally {
    if (Error.prepareStackTrace !== prepareStackTrace) Error.prepareStackTrace = prepareStackTrace;
    if (Error.stackTraceLimit !== stackTraceLimit) Error.stackTraceLimit = stackTraceLimit;
  }
}

const callSites = (_: Error, sites: NodeJS.CallSite[]) => sites;

class SystemProxyAgentImpl extends Agent implements SystemProxyAgent {
  #protocol: string | undefined;
  #defaultPort: number | undefined;
  #source: Routes;
  #ownsSource: boolean;
  #options: Options;
  #connectTimeout: number;
  #tunnel: TunnelSettings;
  #agents = new Pools<http.Agent>({
    idle: (agent) => {
      this.#agents.release(agent);
      agent.destroy();
    },
  });
  #closed = false;
  #connecting = new Set<AbortController>();

  constructor(
    options: Options,
    source: Routes,
    ownsSource: boolean,
    connectTimeout: number,
    tunnel: TunnelSettings,
  ) {
    super({ ...options, maxSockets: Infinity, maxTotalSockets: Infinity });
    this.#options = options;
    this.#source = source;
    this.#ownsSource = ownsSource;
    this.#connectTimeout = connectTimeout;
    this.#tunnel = tunnel;
  }

  get watchError(): Error | null {
    return this.#source.error;
  }

  get protocol(): string {
    return this.#protocol as string;
  }

  set protocol(value: string) {
    if (#protocol in this) this.#protocol = value;
  }

  get defaultPort(): number {
    if (this.#defaultPort !== undefined) return this.#defaultPort;
    const protocol = this.#protocol ?? (calledFromHttps() ? 'https:' : 'http:');
    return protocol === 'https:' ? 443 : 80;
  }

  set defaultPort(value: number) {
    if (#defaultPort in this) this.#defaultPort = value;
  }

  isSecureEndpoint(options?: AgentConnectOpts): boolean {
    const given = options as { secureEndpoint?: unknown; protocol?: unknown } | undefined;
    if (typeof given?.secureEndpoint === 'boolean') return given.secureEndpoint;
    if (typeof given?.protocol === 'string') return given.protocol === 'https:';
    return (this.#protocol ?? (calledFromHttps() ? 'https:' : 'http:')) === 'https:';
  }

  keepSocketAlive(): boolean {
    return false;
  }

  addRequest(req: http.ClientRequest, opts: AgentConnectOpts): void {
    if (req.destroyed) {
      req.onSocket(null as unknown as net.Socket);
      return;
    }
    const aborting = new AbortController();
    aborts.set(req, aborting.signal);
    untilSocket(req, (error) => aborting.abort(error ?? abortedError()), this.#options.timeout);
    this.#connecting.add(aborting);
    const sockets = this.sockets as Record<string, unknown[] | undefined>;
    const settled = () => {
      this.#connecting.delete(aborting);
      for (const name of Object.keys(sockets)) if (sockets[name]?.length === 0) delete sockets[name];
    };
    req.once('socket', settled);
    req.once('close', settled);
    (Agent.prototype as any).addRequest.call(this, req, opts);
  }

  async connect(req: http.ClientRequest, opts: AgentConnectOpts): Promise<http.Agent> {
    if (this.#closed) throw closedError('agent');
    const secure = Boolean(opts.secureEndpoint);
    if ((opts as { socketPath?: string }).socketPath) return this.#agentFor('direct', true, secure, false, req);
    checkPort(opts.port);
    if (hasProxyAuthorization(req)) throw proxyAuthorizationError();
    const websocket = isWebSocket(upgradeHeader(req));
    const protocol = secure ? (websocket ? 'wss:' : 'https:') : websocket ? 'ws:' : 'http:';
    const url = requestUrl(destination(opts, protocol), req.path);
    let route: { steps: string[]; generation: number };
    try {
      route = await abortable(this.#source.resolve(url, speaksTo(proxiedHost(opts))), aborts.get(req));
    } catch (error) {
      if (this.#closed) throw closedError('agent');
      throw error;
    }
    const { steps, generation } = route;
    if (this.#closed) throw closedError('agent');
    if (req.destroyed) throw aborts.get(req)?.reason ?? abortedError();
    if (hasProxyAuthorization(req)) throw proxyAuthorizationError();
    this.#agents.rotate(generation);
    const tunnel = secure || websocket || req.method === 'CONNECT';
    const plan: Plan = {
      index: 0,
      saved: saveRequest(req),
      connectTimeout: this.#connectTimeout,
      get last() {
        return this.index === steps.length - 1;
      },
      next: () => {
        plan.index += 1;
        return this.#agentFor(steps[plan.index], plan.last, secure, tunnel, req);
      },
      probe: () => this.#probe(steps[plan.index], req),
    };
    plans.set(req, plan);
    return this.#agentFor(steps[0], plan.last, secure, tunnel, req);
  }

  #agentFor(step: string, last: boolean, secure: boolean, tunnel: boolean, req: http.ClientRequest): http.Agent {
    if (this.#closed) throw closedError('agent');
    let agent: http.Agent;
    if (step !== 'direct') {
      agent = this.#child(step, tunnel);
    } else if (last) {
      const make = () => (secure ? new PooledHttpsAgent(this.#options) : new PooledHttpAgent(this.#options));
      agent = this.#pooled(`direct:${secure}`, make);
    } else {
      agent = this.#pooled('direct:step', () => new DirectAgent(this.#options));
    }
    return this.#lease(agent, req);
  }

  #socksSocketOptions(): Omit<net.TcpSocketConnectOpts, 'port'> {
    return { ...this.#tunnel.socket, ...(this.#options.socketOptions as object | undefined) };
  }

  #probe(step: string, req: http.ClientRequest): Promise<net.Socket> {
    const proxy = new URL(step);
    const port = Number(proxy.port) || 1080;
    const host = proxy.hostname.replace(/^\[(.*)\]$/, '$1');
    const socket = net.connect({ ...this.#socksSocketOptions(), host, port });
    closeOnAbort(req, socket);
    return dial(socket, this.#connectTimeout).finally(() => socket.destroy());
  }

  #pooled(key: string, make: () => http.Agent): http.Agent {
    return this.#agents.get(key, make);
  }

  #child(step: string, tunnel: boolean): http.Agent {
    return this.#pooled(`${tunnel ? 's' : 'h'}:${step}`, () => {
      if (schemeOf(step).startsWith('socks')) {
        const socketOptions = this.#socksSocketOptions();
        return new StepSocksProxyAgent(withValidEscapes(step), { ...this.#options, socketOptions });
      }
      const passwordState = this.#source.passwordState?.(step) ?? null;
      if (tunnel) return new StepTunnelAgent(step, this.#options, this.#tunnel, passwordState);
      return new StepForwardAgent(step, this.#options, this.#tunnel, passwordState);
    });
  }

  #lease(agent: http.Agent, req: http.ClientRequest): http.Agent {
    req.once('close', this.#agents.lease(agent));
    return agent;
  }

  destroy(): void {
    this.#closed = true;
    if (this.#ownsSource) this.#source.close();
    for (const aborting of [...this.#connecting]) aborting.abort(closedError('agent'));
    this.#connecting.clear();
    for (const agent of this.#agents.take()) agent.destroy();
    super.destroy();
  }
}
