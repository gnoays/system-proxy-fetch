import { SystemProxyFetch } from './bun.mjs';
import { checkFetchOptions, type FetchOptions, type ProxiedFetch } from './portable.mjs';

export { RouteError, Routes } from './core.mjs';
export { basicAuth, negotiateAuth } from './auth.mjs';
export { ProxyTunnelError } from './tunnel.mjs';

const failed = (signal: AbortSignal | null | undefined) => (error: any) => {
  if ((signal?.aborted && error === signal.reason) || error?.name === 'AbortError' || error?.name === 'TimeoutError') throw error;
  throw new TypeError('fetch failed', { cause: error });
};

export function systemProxyFetch(options: FetchOptions = {}): ProxiedFetch {
  checkFetchOptions(options);
  const session = new SystemProxyFetch(options);
  return {
    fetch: (input, init) =>
      session.fetch(input, init).catch(failed(init?.signal !== undefined ? init.signal : input instanceof Request ? input.signal : undefined)),
    close: () => session.close(),
    get watchError() {
      return session.watchError;
    },
  };
}
