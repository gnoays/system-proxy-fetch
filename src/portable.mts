import type { ProxyAuth } from './auth.mjs';
import type { SystemProxyAgentOptions } from './agent.mjs';
import type { SystemProxyFetchOptions } from './bun.mjs';
import type { SystemProxyDispatcherOptions } from './undici.mjs';
import { ROUTES_OPTIONS, type Routes, type RoutesOptions } from './core.mjs';

export interface FetchOptions extends RoutesOptions {
  /** Replaces the watcher, so a `Routes` option beside it throws `ERR_INVALID_ARG_VALUE`.
   * `close()` leaves it open; its owner closes it. */
  routes?: Routes;
  /** Answers a proxy's `407` to CONNECT: `basicAuth`, or `negotiateAuth` with
   * `mechanism: 'kerberos'`. NTLM works on Node alone, as Bun does not say which connection
   * the next request goes on. */
  proxyAuth?: ProxyAuth;
  /** Answers a `407` to a forwarded `http:` request with `proxyAuth`, sending the request
   * again. Default `false`: the 407 is the response. */
  answerForwarded407?: boolean;
}

export interface ProxiedFetch {
  /** The runtime's `fetch`, sent where the settings say. */
  readonly fetch: (input: string | URL | Request, init?: RequestInit) => Promise<Response>;
  /** Refuses later requests. Requests under way finish; the promise settles once they have,
   * and the watcher this made closes then. On Node a request is under way until its body has
   * arrived, which for a body larger than undici buffers means read or cancelled; on Bun
   * until its response arrives. On Node a redirect after `close()` is a later request, as
   * undici's `fetch` sends it as one, and fails with `ERR_PROXY_CLOSED`; Bun follows it. */
  close(): Promise<void>;
  /** The last failed re-read of the settings, while the snapshot before it is in use. A
   * re-read that succeeds with the same settings leaves it set: the next change clears it. */
  readonly watchError: Error | null;
}

/** `init`'s members, read through the prototype chain as `fetch` reads them, as own
 * properties of a plain object. A value that is not an object is returned as it is. */
export function initMembers<T>(init: T): T {
  if (init === null || (typeof init !== 'object' && typeof init !== 'function')) return init;
  const members: Record<string, unknown> = {};
  for (let level: object | null = init; level !== null && level !== Object.prototype; level = Object.getPrototypeOf(level)) {
    for (const name of Object.getOwnPropertyNames(level)) {
      if (name !== 'constructor' && !(name in members)) members[name] = (init as Record<string, unknown>)[name];
    }
  }
  return members as T;
}

interface Clients {
  dispatcher?: true;
  bun?: true;
  agent?: true;
}
const CLIENT_OPTIONS = {
  routes: { dispatcher: true, bun: true, agent: true },
  proxyAuth: { dispatcher: true, bun: true, agent: true },
  answerForwarded407: { dispatcher: true, bun: true },
  proxyTls: { dispatcher: true, agent: true },
  requestTls: { dispatcher: true },
  connectTimeout: { dispatcher: true, agent: true },
  connections: { dispatcher: true },
  pipelining: { dispatcher: true },
  headersTimeout: { dispatcher: true },
  bodyTimeout: { dispatcher: true },
  keepAliveTimeout: { dispatcher: true },
  keepAliveMaxTimeout: { dispatcher: true },
  allowH2: { dispatcher: true },
  tls: { bun: true },
  keepAlive: { bun: true, agent: true },
} satisfies Record<string, Clients>;

type Table = typeof CLIENT_OPTIONS;
type Taken<C extends keyof Clients> = { [K in keyof Table]: Table[K] extends Record<C, true> ? K : never }[keyof Table];
type Own<T> = Exclude<keyof T, keyof RoutesOptions>;
type Same<A, B> = [A] extends [B] ? ([B] extends [A] ? true : false) : false;
type Holds<T extends true> = T;
type TableMatchesTypes = Holds<
  [
    Same<Taken<'dispatcher'>, Own<SystemProxyDispatcherOptions>>,
    Same<Taken<'bun'>, Own<SystemProxyFetchOptions>>,
    Same<Taken<'dispatcher'> & Taken<'bun'>, Own<FetchOptions>>,
    Same<Taken<'agent'>, keyof Table & Own<SystemProxyAgentOptions>>,
  ] extends [true, true, true, true]
    ? true
    : false
>;

export const optionsOf = (client: keyof Clients): ReadonlySet<string> =>
  new Set([
    ...ROUTES_OPTIONS,
    ...Object.keys(CLIENT_OPTIONS).filter((name) => (CLIENT_OPTIONS as Record<string, Clients>)[name][client]),
  ]);

export const othersOf = (client: keyof Clients): ReadonlySet<string> =>
  new Set(Object.keys(CLIENT_OPTIONS).filter((name) => !(CLIENT_OPTIONS as Record<string, Clients>)[name][client]));

const OPTIONS = new Set([...optionsOf('dispatcher')].filter((name) => optionsOf('bun').has(name)));

/** Throws `ERR_INVALID_ARG_VALUE` for an option one of the runtimes lacks, so that options
 * accepted on one runtime are accepted on every runtime. */
export function checkFetchOptions(options: object): void {
  for (const [name, value] of Object.entries(options)) {
    if (value === undefined || OPTIONS.has(name)) continue;
    const clients = Object.hasOwn(CLIENT_OPTIONS, name) ? (CLIENT_OPTIONS as Record<string, Clients>)[name] : {};
    const takers = [
      ...(clients.dispatcher ? ['SystemProxyDispatcher (Node)'] : []),
      ...(clients.bun ? ['SystemProxyFetch (Bun)'] : []),
    ];
    throw Object.assign(
      new TypeError(
        takers.length > 0
          ? `systemProxyFetch does not take the ${name} option, which not every runtime has; use ${takers.join(' or ')} for it`
          : `systemProxyFetch does not take the ${name} option`,
      ),
      { code: 'ERR_INVALID_ARG_VALUE' },
    );
  }
}
