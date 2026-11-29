import { SystemProxyDispatcher } from './undici.mjs';
import { checkFetchOptions, initMembers, type FetchOptions, type ProxiedFetch } from './portable.mjs';

export { RouteError, Routes } from './core.mjs';
export type { PasswordState, RoutesOptions } from './core.mjs';
export { basicAuth, negotiateAuth } from './auth.mjs';
export { ProxyTunnelError } from './tunnel.mjs';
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
export type { FetchOptions, ProxiedFetch } from './portable.mjs';

const wrapped = new WeakMap<object, typeof globalThis.fetch>();

/**
 * A `fetch` that sends each request where the operating system would, on Node and on Bun
 * 1.4.3 or later. It takes the options both runtimes have; any other throws
 * `ERR_INVALID_ARG_VALUE`. A `dispatcher`, `proxy` or `session` in `init` is ignored.
 *
 * On Node it is the global `fetch`; on Bun, Bun's own, without SOCKS. On both a failure
 * rejects with a `TypeError` whose `cause` is the error (a refused CONNECT's is
 * `ProxyTunnelError`), and an abort with its reason. On Bun a request with a stream body
 * goes to the first step alone, as Bun cannot send it again. Deno's global `fetch` ignores a
 * dispatcher, so there this throws: give `SystemProxyDispatcher` to the `fetch` of
 * `npm:undici`.
 */
export function systemProxyFetch(options: FetchOptions = {}): ProxiedFetch {
  if ('Deno' in globalThis) {
    throw new TypeError("systemProxyFetch does not run on Deno: give SystemProxyDispatcher to npm:undici's fetch");
  }
  if ('Bun' in globalThis) {
    throw new TypeError("this systemProxyFetch is Node's: Bun loads its own through the 'bun' export condition");
  }
  checkFetchOptions(options);
  const dispatcher = new SystemProxyDispatcher(options);
  const send = wrapped.get(globalThis.fetch) ?? globalThis.fetch;
  const fetch: ProxiedFetch['fetch'] = (input, init) => send(input, { ...initMembers(init), dispatcher } as unknown as RequestInit);
  wrapped.set(fetch, send);
  return {
    fetch,
    close: () => dispatcher.close(),
    get watchError() {
      return dispatcher.watchError;
    },
  };
}
