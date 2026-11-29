import { answerRounds, basicCredentials, challengesOf, untilStopped, type ProxyAuth } from './auth.mjs';
import type { PasswordState } from './core.mjs';
import { Inflight, Pools, Routes, answeredFailures, checkProxyAuth, checkRoutesAlone, closedError, isConnectError, splitRoutesOptions, type RoutesOptions } from './core.mjs';
import { REDIRECT_STATUSES } from './pacfetch.mjs';
import { initMembers, optionsOf } from './portable.mjs';
import { proxyAuthorizationError } from './request.mjs';
import { ProxyTunnelError } from './tunnel.mjs';

export { RouteError, Routes } from './core.mjs';
export { ProxyTunnelError } from './tunnel.mjs';
export type { PasswordState, RoutesOptions } from './core.mjs';
export { basicAuth, negotiateAuth } from './auth.mjs';
export type {
  BasicAuthRequest,
  BasicCredentials,
  KerberosClient,
  KerberosModule,
  NegotiateAuthOptions,
  NegotiateMechanism,
  ProxyAuth,
  ProxyAuthContext,
  ProxyAuthSession,
} from './auth.mjs';

type FetchProxyOption = false | { url: string; headers?: Record<string, string>; respectNoProxy?: boolean };
interface FetchSession {
  readonly fetch: (input: string | URL | Request, init?: RequestInit) => Promise<Response>;
  close(): void;
}
interface FetchSessionInit {
  proxy?: FetchProxyOption;
  tls?: unknown;
  keepAlive?: unknown;
}
type FetchSessionClass = new (init?: FetchSessionInit) => FetchSession;
type BunFetch = (input: string | URL | Request, init?: RequestInit) => Promise<Response>;

export interface SystemProxyFetchOptions extends RoutesOptions {
  /** Replaces the watcher. `close()` leaves it open; its owner closes it. */
  routes?: Routes;
  /** Bun's `tls` for every session: it applies to an `https:` proxy and to the destination
   * alike. A request's own `tls` replaces it as a whole. */
  tls?: unknown;
  /** Bun's `keepAlive` for every session. */
  keepAlive?: unknown;
  /** Answers a proxy's `407` to the CONNECT an `https:` request goes through, and to a
   * forwarded `http:` request when `answerForwarded407` is set: `basicAuth`, or
   * `negotiateAuth` with `mechanism: 'kerberos'` (NTLM, `'spnego'`'s fallback, needs the same
   * connection, which Bun does not give). A request whose `init.body` is a stream is not sent
   * again: to CONNECT it fails with the 407, and forwarded the 407 is the response, as it is
   * when `proxyAuth` gives up. `start` runs once for each request sent through a proxy, each
   * redirect a fetch follows included, and `basicAuth`'s `lookup` once for each such request
   * the proxy refuses. */
  proxyAuth?: ProxyAuth;
  /** Answers a `407` to a forwarded `http:` request with `proxyAuth`. The answer sends the
   * body again, so an origin that acted on the request acts on it twice. Default `false`:
   * the 407 is the response. */
  answerForwarded407?: boolean;
}

const UNSUPPORTED: Record<string, string> = {
  connectTimeout: "Bun's fetch has no connect phase to limit; a proxy that does not answer waits for the operating system's timeout",
  proxyTls: 'tls applies to the proxy and the destination alike',
  requestTls: 'tls applies to the proxy and the destination alike',
  dispatcher: 'this class is the fetch; it takes no dispatcher',
};
const OPTIONS = optionsOf('bun');

function checkBunOptions(options: object): void {
  for (const [name, value] of Object.entries(options)) {
    if (value === undefined || OPTIONS.has(name)) continue;
    const reason = Object.hasOwn(UNSUPPORTED, name) ? UNSUPPORTED[name] : undefined;
    throw Object.assign(
      new TypeError(`SystemProxyFetch does not ${reason === undefined ? 'take' : 'support'} the ${name} option${reason ? `: ${reason}` : ''}`),
      { code: 'ERR_INVALID_ARG_VALUE' },
    );
  }
}


const SPEAKS = new Set(['http', 'https']);
const speaks = (scheme: string) => SPEAKS.has(scheme);

const NORMALIZED_METHODS = new Set(['DELETE', 'GET', 'HEAD', 'OPTIONS', 'POST', 'PUT']);

function methodOf(method: string): string {
  method = String(method);
  const upper = method.toUpperCase();
  if (NORMALIZED_METHODS.has(upper)) return upper;
  if (method === upper || method === method.toLowerCase()) return method;
  throw Object.assign(new TypeError(`Bun sends the method ${method}, in mixed case, as GET`), { code: 'ERR_INVALID_ARG_VALUE' });
}

const BUN_CONNECT_CODES = new Set([
  'ECONNREFUSED',
  'EHOSTUNREACH',
  'ENETUNREACH',
  'ENOTFOUND',
  'EAI_AGAIN',
]);

const MAX_REDIRECTS = 20;
function followed(response: Response, url: string): Response {
  const clone = Response.prototype.clone;
  return Object.defineProperties(response, {
    redirected: { value: true },
    url: { value: url },
    clone: { value: () => followed(clone.call(response), url) },
  });
}
const BODY_HEADERS = ['content-encoding', 'content-language', 'content-location', 'content-type'];

const isOneShot = (body: unknown): boolean =>
  body instanceof ReadableStream ||
  (body !== null && typeof body === 'object' && Symbol.asyncIterator in body);

const signalOf = (input: string | URL | Request, init: RequestInit): AbortSignal | null | undefined =>
  init.signal !== undefined ? init.signal : input instanceof Request ? input.signal : undefined;

type BlobPart = NonNullable<ConstructorParameters<typeof Blob>[0]>[number];
async function readAll(stream: ReadableStream<BlobPart>, signal: AbortSignal | null | undefined): Promise<Uint8Array> {
  const reader = stream.getReader();
  const stop = () => void reader.cancel(signal!.reason).catch(() => {});
  if (signal?.aborted) stop();
  else signal?.addEventListener('abort', stop, { once: true });
  try {
    const chunks: BlobPart[] = [];
    for (let read = await reader.read(); !read.done; read = await reader.read()) chunks.push(read.value);
    if (signal?.aborted) throw signal.reason;
    return new Uint8Array(await new Blob(chunks).arrayBuffer());
  } finally {
    signal?.removeEventListener('abort', stop);
  }
}

function sessionProxy(step: string, passwordState: PasswordState | null): FetchProxyOption {
  if (step === 'direct') return false;
  const url = new URL(step);
  const authorization = basicCredentials(url, passwordState);
  url.username = '';
  url.password = '';
  return authorization === undefined
    ? { url: url.href, respectNoProxy: false }
    : { url: url.href, headers: { 'Proxy-Authorization': authorization }, respectNoProxy: false };
}

function tunnelError(error: any, step: string, passwordState: PasswordState | null, answerable: boolean): unknown {
  if (error?.code !== 'ERR_PROXY_TUNNEL' || typeof error.status !== 'number') return error;
  const headers: Record<string, string[]> = Object.create(null);
  error.headers?.forEach?.((value: string, name: string) => (headers[name] ??= []).push(value));
  return Object.assign(new ProxyTunnelError(new URL(step), error.status, headers, passwordState, answerable), { cause: error });
}

/**
 * Bun's `fetch`, routed by the OS proxy settings layered with `*_proxy`. `fetch` is bound:
 * hand it to anything that takes a `fetch`. It speaks `http` and `https` proxies. If a
 * connection fails before it is open (refused, unreachable, a name that does not resolve),
 * the request goes to the next step. A request whose `init.body` is a stream goes to the
 * first step only. A `Request` input's body is buffered in full for the next step, for a
 * redirect and for a `proxyAuth` answer. A step that has the request and gives no response
 * is not replaced. A refused CONNECT fails with `ProxyTunnelError`.
 */
export class SystemProxyFetch {
  #routes: Routes;
  #ownsRoutes: boolean;
  #Session: FetchSessionClass;
  #init: FetchSessionInit;
  #sessions = new Pools<FetchSession>({
    retire: (session) => session.close(),
    idle: (session) => {
      session.close();
      this.#sessions.release(session);
    },
  });
  #closed = false;
  #inflight = new Inflight();
  #closing: Promise<void> | null = null;
  #bunFetch: BunFetch;
  #proxyAuth: ProxyAuth | undefined;
  #answerForwarded: boolean;

  constructor(options: SystemProxyFetchOptions = {}) {
    const [routesOptions, others] =
      splitRoutesOptions(options);
    checkBunOptions(others);
    const { routes, tls, keepAlive, proxyAuth, answerForwarded407 } = others;
    checkRoutesAlone(routes, routesOptions);
    checkProxyAuth(proxyAuth);
    this.#proxyAuth = proxyAuth ?? undefined;
    this.#answerForwarded = answerForwarded407 === true;
    const bun = (globalThis as { Bun?: { FetchSession?: FetchSessionClass; fetch?: BunFetch } }).Bun;
    if (typeof bun?.FetchSession !== 'function' || typeof bun.fetch !== 'function') {
      throw new TypeError('SystemProxyFetch needs Bun 1.4.3 or later, for Bun.FetchSession');
    }
    this.#Session = bun.FetchSession;
    this.#bunFetch = bun.fetch;
    this.#init = {
      ...(tls !== undefined && { tls }),
      ...(keepAlive !== undefined && { keepAlive }),
    };
    this.#ownsRoutes = !routes;
    this.#routes = routes ?? new Routes(routesOptions);
  }

  /** The last failed re-read of the settings, while the snapshot before it is in use. A
   * re-read that succeeds with the same settings leaves it set: the next change clears it. */
  get watchError(): Error | null {
    return this.#routes.error;
  }

  /** Bun's `fetch`, sent where the settings say. A `proxy` or `session` in `init` is
   * ignored: the route chooses them. Each URL a redirect leads to takes its own route. A
   * failure rejects with the error itself (`RouteError`, `ProxyTunnelError`, Bun's own);
   * `systemProxyFetch` wraps it in a `TypeError`, as Node's `fetch` does. */
  readonly fetch = async (input: string | URL | Request, init: RequestInit | null = {}): Promise<Response> => {
    if (this.#closed) throw closedError('fetch');
    const { proxy: _proxy, session: _session, ...rest } = initMembers(init ?? {}) as RequestInit & { proxy?: unknown; session?: unknown };
    if (rest.body === null) delete rest.body;
    if (rest.method !== undefined) rest.method = methodOf(rest.method);
    const url = input instanceof Request ? input.url : String(input);
    const protocol = new URL(url).protocol;
    if (protocol !== 'http:' && protocol !== 'https:') return this.#bunFetch(input, rest);
    if ((rest as { unix?: unknown }).unix) return this.#local(input, rest);
    const headers = new Headers(rest.headers ?? (input instanceof Request ? input.headers : undefined));
    if (headers.has('proxy-authorization')) throw proxyAuthorizationError();
    if (rest.headers != null) rest.headers = headers;
    const mode = rest.redirect ?? (input instanceof Request ? input.redirect : 'follow');
    const end = this.#inflight.begin();
    try {
      if (mode !== 'follow') return await this.#route(input, rest);
      return await this.#follow(input, rest, url);
    } finally {
      end();
    }
  };

  async #local(input: string | URL | Request, rest: RequestInit): Promise<Response> {
    const session = this.#session('direct', this.#routes.generation);
    const release = this.#sessions.lease(session);
    const end = this.#inflight.begin();
    try {
      return await session.fetch(input, rest);
    } finally {
      release();
      end();
    }
  }

  async #follow(input: string | URL | Request, rest: RequestInit, url: string): Promise<Response> {
    const given = rest.body != null;
    const copy = input instanceof Request && input.body !== null && !given ? input.clone() : null;
    const spare = copy !== null && rest.headers != null ? new Request(copy, { headers: rest.headers }) : copy;
    const spareType = spare?.headers.get('content-type') ?? null;
    let method = rest.method ?? (input instanceof Request ? input.method : 'GET');
    const headers = new Headers(rest.headers ?? (input instanceof Request ? input.headers : undefined));
    const signal = signalOf(input, rest);
    let body: RequestInit['body'] = given ? rest.body : undefined;
    let current = url;
    let spareRead = false;
    try {
      let response = await this.#route(input, { ...rest, redirect: 'manual' });
      for (let redirects = 0; ; redirects += 1) {
        const location = REDIRECT_STATUSES.has(response.status) ? response.headers.get('location') : null;
        if (location === null) {
          return redirects === 0
            ? response
            : followed(response, Object.assign(new URL(current), { hash: '' }).href);
        }
        await response.body?.cancel().catch(() => {});
        if (redirects === MAX_REDIRECTS) throw new TypeError(`more than ${MAX_REDIRECTS} redirects`);
        const next = new URL(location, current);
        if (next.protocol !== 'http:' && next.protocol !== 'https:') {
          throw new TypeError(`a redirect to ${next.protocol} is not followed`);
        }
        const status = response.status;
        const upper = method.toUpperCase();
        if (status !== 303 && body != null && isOneShot(body)) {
          throw new TypeError('a redirect cannot send a stream body again');
        }
        if (((status === 301 || status === 302) && upper === 'POST') || (status === 303 && upper !== 'GET' && upper !== 'HEAD')) {
          method = 'GET';
          body = null;
          for (const name of BODY_HEADERS) headers.delete(name);
        } else if (body === undefined && spare !== null) {
          spareRead = true;
          body = await readAll(spare.body!, signal);
          if (spareType !== null && !headers.has('content-type')) headers.set('content-type', spareType);
        }
        if (next.origin !== new URL(current).origin) {
          for (const name of ['authorization', 'cookie', 'host']) headers.delete(name);
        }
        current = next.href;
        response = await this.#route(current, {
          ...rest,
          method,
          headers,
          body: body ?? null,
          ...(signal && { signal }),
          redirect: 'manual',
        });
      }
    } finally {
      if (spare !== null && !spareRead) void spare.body?.cancel().catch(() => {});
    }
  }

  async #route(input: string | URL | Request, rest: RequestInit): Promise<Response> {
    const url = input instanceof Request ? input.url : String(input);
    const signal = signalOf(input, rest);
    const resolving = this.#routes.resolve(url, speaks);
    const { steps, generation } = await (signal ? untilStopped(resolving, signal) : resolving);
    const oneShot = isOneShot(rest.body);
    const last = oneShot ? 0 : steps.length - 1;
    const tunnelled = new URL(url).protocol === 'https:';
    for (let index = 0; ; index += 1) {
      const step = steps[index];
      const session = this.#session(step, generation);
      const answers =
        this.#proxyAuth !== undefined && step !== 'direct' && !oneShot && (tunnelled || this.#answerForwarded);
      const kept = index < last || answers;
      const attempt = () => (kept && input instanceof Request && input.body !== null && rest.body == null ? input.clone() : input);
      const init = signal ? { ...rest, signal } : rest;
      const end = this.#sessions.lease(session);
      try {
        if (!answers) return await session.fetch(attempt(), init);
        return await this.#answering(session, step, attempt, init, url, tunnelled);
      } catch (error) {
        if (index === last || signal?.aborted || !isConnectError(error, BUN_CONNECT_CODES)) {
          throw tunnelError(error, step, this.#routes.passwordState?.(step) ?? null, this.#proxyAuth !== undefined);
        }
      } finally {
        end();
      }
    }
  }

  async #answering(
    session: FetchSession,
    step: string,
    attempt: () => string | URL | Request,
    init: RequestInit,
    url: string,
    tunnelled: boolean,
  ): Promise<Response> {
    const proxy = new URL(step);
    const destination = new URL(url);
    const target = `${destination.hostname}:${destination.port || (tunnelled ? '443' : '80')}`;
    const passwordState = this.#routes.passwordState?.(step) ?? null;
    const stopped = new AbortController();
    const given = init.signal ?? undefined;
    const onAbort = () => stopped.abort(given!.reason);
    if (given?.aborted) onAbort();
    else given?.addEventListener('abort', onAbort, { once: true });
    let challenged = false;
    try {
      return await answerRounds<Response>({
        session: this.#proxyAuth!.start(proxy, target, { passwordState, signal: stopped.signal, forwarded: !tunnelled }),
        fallback: () => undefined,
        wait: (waiting) => untilStopped(waiting, stopped.signal),
        send: async (credentials, last) => {
          const answered = credentials === undefined
            ? init
            : { ...init, proxy: { ...(sessionProxy(step, passwordState) as object), headers: { 'Proxy-Authorization': credentials } } };
          let response: Response;
          try {
            response = await session.fetch(attempt(), answered);
          } catch (error: any) {
            if (error?.code !== 'ERR_PROXY_TUNNEL' || error.status !== 407 || last) throw error;
            challenged = true;
            const values = error.headers?.get?.('proxy-authenticate');
            return {
              challenges: challengesOf(values ? [values] : []),
              sameConnection: false,
              refused: () => {
                throw error;
              },
            };
          }
          if (tunnelled || response.status !== 407 || last) return { done: response };
          challenged = true;
          const values = response.headers.get('proxy-authenticate');
          return {
            challenges: challengesOf(values ? [values] : []),
            sameConnection: false,
            refused: () => response,
            discard: () => response.body?.cancel().catch(() => {}),
          };
        },
      });
    } catch (error) {
      stopped.abort(error);
      if (challenged && typeof error === 'object' && error !== null) answeredFailures.add(error);
      throw error;
    } finally {
      given?.removeEventListener('abort', onAbort);
    }
  }

  #session(step: string, generation: number): FetchSession {
    this.#sessions.rotate(generation);
    return this.#sessions.get(step, () => {
      const proxy = sessionProxy(step, this.#routes.passwordState?.(step) ?? null);
      return new this.#Session({ ...this.#init, proxy });
    });
  }

  /** Refuses later requests and closes the idle connections of every session. Requests under
   * way finish; the promise settles once they have, and the watcher this made closes then. */
  close(): Promise<void> {
    this.#closed = true;
    this.#sessions.retireAll();
    if (this.#closing) return this.#closing;
    const closeRoutes = () => {
      if (this.#ownsRoutes) this.#routes.close();
    };
    if (this.#inflight.busy) this.#closing = this.#inflight.drained().then(closeRoutes);
    else this.#closing = Promise.resolve(closeRoutes());
    return this.#closing;
  }

  [Symbol.dispose](): void {
    this.close();
  }
}
