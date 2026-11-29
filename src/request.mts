import type { ClientRequest, OutgoingHttpHeader } from 'node:http';

interface Internals {
  _header: string | null;
  _headerSent: boolean;
  outputData?: { data: string | Buffer }[];
  outputSize: number;
}

const internals = (req: ClientRequest) => req as unknown as Internals;

/**
 * Until `req` has a socket: calls `destroyed` when it is destroyed, with the error it is
 * destroyed with if any, and emits its `'timeout'` when its timeout (the `timeout` option, or
 * `setTimeout()`, else `agentTimeout`) passes. Call this from `addRequest()`, before the
 * caller can call `setTimeout()`.
 */
export function untilSocket(
  req: ClientRequest,
  destroyed: (error: Error | undefined) => void,
  agentTimeout?: number,
): void {
  const { destroy, setTimeout: setRequestTimeout } = req;
  let timer: NodeJS.Timeout | undefined;
  const arm = (ms: number | undefined) => {
    clearTimeout(timer);
    timer = ms ? setTimeout(() => req.emit('timeout'), ms) : undefined;
  };
  let finished = false;
  const done = () => {
    finished = true;
    clearTimeout(timer);
    req.off('socket', done);
    req.off('close', done);
    if (req.destroy === watchedDestroy) req.destroy = destroy;
    if (req.setTimeout === watchedSetTimeout) req.setTimeout = setRequestTimeout;
  };
  const watchedDestroy = function (this: ClientRequest, ...args: Parameters<ClientRequest['destroy']>) {
    if (!finished) {
      done();
      destroyed(args[0]);
    }
    return destroy.apply(this, args);
  };
  const watchedSetTimeout = function (this: ClientRequest, ms: number, callback?: () => void) {
    setRequestTimeout.call(this, ms, callback);
    if (!finished) arm(ms);
    return this;
  };
  req.destroy = watchedDestroy;
  req.setTimeout = watchedSetTimeout as ClientRequest['setTimeout'];
  req.once('socket', done);
  req.once('close', done);
  arm((req as ClientRequest & { timeout?: number }).timeout ?? agentTimeout);
}

/** `req`'s `Upgrade` value. A request made with its headers as an array has them in the stored
 * header alone, where `getHeader()` does not look, one line for each value. */
export function upgradeHeader(req: ClientRequest): OutgoingHttpHeader | undefined {
  const value = req.getHeader('upgrade');
  if (value !== undefined) return value;
  const head = internals(req)._header;
  const lines = head ? Array.from(head.matchAll(/\r\nupgrade:[ \t]*([^\r]*)/gi), (line) => line[1]) : [];
  return lines.length ? lines : undefined;
}

export const PROXY_HEADERS = ['Proxy-Authorization', 'Proxy-Connection'] as const;

export const proxyAuthorizationError = () =>
  Object.assign(new TypeError("a proxy's credentials go in its URL or come from proxyAuth, not in a Proxy-Authorization header"), {
    code: 'ERR_INVALID_ARG_VALUE',
  });

export function hasProxyAuthorization(req: ClientRequest): boolean {
  return req.hasHeader('proxy-authorization') || /\r\nproxy-authorization:/i.test(internals(req)._header ?? '');
}

/** What a proxy agent changes on a request, kept to put back. The caller's other headers are
 * left as they are when it is put back, ones set since included. */
export interface SavedRequest {
  path: string;
  headers: Map<string, OutgoingHttpHeader | undefined>;
  header: string | null;
}

export function saveRequest(req: ClientRequest): SavedRequest {
  const raw = new Map(req.getRawHeaderNames().map((name) => [name.toLowerCase(), name]));
  return {
    path: req.path,
    headers: new Map(PROXY_HEADERS.map((name) => [raw.get(name.toLowerCase()) ?? name, req.getHeader(name)])),
    header: internals(req)._header,
  };
}

/**
 * Restores what `saved` holds. A header stored while the agent has the request rewritten
 * carries the rewrite, the proxy's credentials included, so that rewrite is undone too.
 */
export function restoreRequest(req: ClientRequest, saved: SavedRequest): void {
  const inner = internals(req);
  const head = inner._header;
  req.path = saved.path;
  inner._header = null;
  for (const [name, value] of saved.headers) {
    if (value === undefined) req.removeHeader(name);
    else if (req.getHeader(name) !== value) req.setHeader(name, value);
  }
  if (head === null) return;
  requeue(inner, head, saved.header ?? editHead(head, saved.path, saved.headers));
}

/**
 * Changes the request through `edit`, which sets its path and the proxy headers. A header
 * that is already stored is edited to match, in place and in the queued write that carries
 * it. A header not stored yet is left to Node. The caller can then still set headers, and
 * `end(body)` still sends a `Content-Length`.
 */
export function rewriteHeader(req: ClientRequest, edit: () => void): void {
  const inner = internals(req);
  const head = inner._header;
  if (head === null) {
    edit();
    return;
  }
  inner._header = null;
  edit();
  const values = new Map<string, OutgoingHttpHeader | undefined>();
  for (const name of PROXY_HEADERS) {
    const value = req.getHeader(name);
    if (value !== undefined) values.set(name, value);
  }
  requeue(inner, head, editHead(head, req.path, values));
}

function editHead(head: string, path: string, values: Map<string, OutgoingHttpHeader | undefined>): string {
  const [line, ...fields] = head.slice(0, -4).split('\r\n');
  const names = new Set([...values.keys()].map((name) => name.toLowerCase()));
  const kept = fields.filter((field) => !names.has(field.slice(0, field.indexOf(':')).trim().toLowerCase()));
  for (const [name, value] of values) {
    if (value === undefined) continue;
    for (const item of Array.isArray(value) ? value : [value]) kept.push(`${name}: ${item}`);
  }
  return [line.replace(/^(\S+) \S+/, (_, method: string) => `${method} ${path}`), ...kept].join('\r\n') + '\r\n\r\n';
}

function requeue(inner: Internals, from: string, to: string): void {
  inner._header = to;
  const first = inner.outputData?.[0];
  if (first && typeof first.data === 'string' && first.data.startsWith(from)) {
    first.data = to + first.data.slice(from.length);
    inner.outputSize += to.length - from.length;
  } else if (inner._headerSent) {
    throw new Error('the request header is queued where the agent cannot rewrite it');
  }
}
