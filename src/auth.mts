import type { PasswordState } from './core.mjs';
import {
  negotiateClient,
  negotiateStep,
  proxySpn,
  type KerberosClient,
  type KerberosModule,
  type NegotiateMechanism,
} from './negotiate.mjs';

export type { PasswordState } from './core.mjs';
export type { KerberosClient, KerberosModule } from './negotiate.mjs';

export type { NegotiateMechanism } from './negotiate.mjs';

/**
 * Answers a proxy's `407` to CONNECT. `start` runs once for each tunnel opened through a
 * proxy, and not for a direct step. On the `http.Agent`, a plain `http:` request that an
 * HTTP proxy forwards carries only the `Basic` credentials of the proxy URL. With
 * `answerForwarded407`, `SystemProxyDispatcher` and Bun's `SystemProxyFetch` also run
 * `start` for it, and `respond` for its `407`, with `sameConnection` false. `target` is the
 * CONNECT request target, or the destination of a forwarded request in the same form:
 * `host:port` with an IPv6 host in brackets, as Digest's `uri` needs it. A proxy URL with a
 * user name and no password is passed with the user name, for a session that finds the
 * password elsewhere; `context.passwordState` says where the settings left it.
 */
export interface ProxyAuth {
  start(proxy: URL, target: string, context: ProxyAuthContext): ProxyAuthSession;
}

/** What the settings say about the proxy `start` is called for. */
export interface ProxyAuthContext {
  /** Why the proxy URL has no password, or `present` when it has one; `null` where the
   * settings give no user name, or the step came from a PAC script. `in-keychain`: macOS
   * keeps the password in the keychain. `not-read`: GNOME holds one in dconf that
   * `proxy-watch` does not read. Neither is fetched by this package. */
  passwordState: PasswordState | null;
  /** Aborts when the tunnel stops waiting: its timeout passes, the request is aborted, or it
   * fails. The request then fails without waiting on `initial()` or `respond()`, and their
   * answer is dropped. A lookup that prompts the user or asks a server can listen for this
   * and stop. On `SystemProxyDispatcher`, a CONNECT tunnel's signal aborts on `destroy()` or
   * on the tunnel's timeout, and not when a `fetch` aborts. A forwarded request's signal
   * aborts with that request or on `destroy()`. */
  signal: AbortSignal;
  /** True for a plain `http:` request forwarded to the proxy, false for a CONNECT. A `407`
   * to a forwarded request can come from the origin: the proxy passes the response on, and
   * the origin writes its `Proxy-Authenticate`, `realm` included. Credentials looked up
   * without a person reading the realm are chosen by the proxy only. A prompt names the
   * proxy and does not trust the realm. */
  forwarded: boolean;
}

/** One tunnel's exchange with its proxy. */
export interface ProxyAuthSession {
  /** The `Proxy-Authorization` the first CONNECT carries, in place of the `Basic`
   * credentials of the proxy URL. `undefined` keeps those. */
  initial?(): Promise<string | undefined>;
  /**
   * The `Proxy-Authorization` for the next CONNECT. `challenges` holds the challenges of a
   * `407`, one per element; a header that lists several is split into them. `undefined`
   * gives up, and the request fails with the 407. `sameConnection` is false when the next
   * CONNECT goes on a new connection: the proxy closed this one or said it would, or its 407
   * could not be read to the end. A scheme bound to its connection, such as NTLM, starts over
   * there or gives up. A `Negotiate` or `NTLM` answer that follows one of its own on the same
   * connection goes there only: if the connection closes while `respond` computes it, the
   * answer goes nowhere and `start` runs again for a new session on a new connection. Any
   * other answer whose connection closes first, the session's first `Negotiate` or `NTLM`
   * answer included, goes on a new connection. A `Negotiate` or `NTLM` answer the proxy
   * closes the connection on after reading also starts a new session; any other is sent
   * again on a new connection. Called at most three times for one session.
   */
  respond(challenges: string[], sameConnection: boolean): Promise<string | undefined>;
}

export function untilStopped<T>(given: T | PromiseLike<T>, signal: AbortSignal): Promise<T> {
  const waiting = Promise.resolve(given);
  if (signal.aborted) {
    waiting.catch(() => {});
    return Promise.reject(signal.reason);
  }
  let onAbort = () => {};
  const stopped = new Promise<never>((_, reject) => {
    onAbort = () => reject(signal.reason);
    signal.addEventListener('abort', onAbort, { once: true });
  });
  waiting.catch(() => {});
  return Promise.race([waiting, stopped]).finally(() => signal.removeEventListener('abort', onAbort));
}

export function challengesOf(values: string[]): string[] {
  const challenges: string[] = [];
  for (const value of values) {
    for (const part of value.match(/(?:[^",]|"(?:[^"\\]|\\.)*"?)+/g) ?? []) {
      const text = part.trim();
      if (!text) continue;
      const opens = /^[!#$%&'*+.^_`|~0-9a-z-]+(?:\s+[^=\s]|\s*$)/i.test(text);
      if (opens || challenges.length === 0) challenges.push(text);
      else challenges[challenges.length - 1] += `, ${text}`;
    }
  }
  return challenges;
}

export const ROUNDS = 3;

export type Round<T> =
  | { done: T }
  /** A 407 the session may answer. `refused` is the outcome, or throws it, where the session
   * gives up; `discard` drops what the 407 holds before the next attempt, or before an error
   * from `respond`. */
  | { challenges: string[]; sameConnection: boolean; refused: () => T; discard?: () => unknown }
  /** The answer sent belongs to a connection that has closed: the exchange starts over with
   * `restart`, a new session, with every round of `ROUNDS` ahead of it. */
  | { restart: ProxyAuthSession };

/**
 * Sends a request through a proxy and answers its `407`s with `session`, for every client
 * alike. `send` makes one attempt with the `Proxy-Authorization` given (`undefined` for
 * none) and is told when it is the last, whose 407 is its outcome; without a session every
 * attempt is the last. `fallback` gives the credentials where `initial()` gives none, and
 * `wait` races each wait on the session (a prompt, a KDC) against the request ending. `null`
 * from a JavaScript session gives up as `undefined` does.
 */
export async function answerRounds<T>({
  session,
  fallback,
  wait,
  send,
}: {
  session: ProxyAuthSession | undefined;
  fallback: () => string | undefined;
  wait: <W>(waiting: Promise<W>) => Promise<W>;
  send: (credentials: string | undefined, last: boolean) => Promise<Round<T>>;
}): Promise<T> {
  const first = async (from: ProxyAuthSession | undefined) =>
    from?.initial ? ((await wait(from.initial())) ?? fallback()) : fallback();
  let credentials = await first(session);
  for (let round = 0; ; ) {
    const outcome = await send(credentials, !session || round === ROUNDS);
    if ('done' in outcome) return outcome.done;
    if ('restart' in outcome) {
      session = outcome.restart;
      credentials = await first(session);
      round = 0;
      continue;
    }
    let next: string | undefined;
    try {
      next = (await wait(session!.respond(outcome.challenges, outcome.sameConnection))) ?? undefined;
    } catch (error) {
      await outcome.discard?.();
      throw error;
    }
    if (next === undefined) return outcome.refused();
    await outcome.discard?.();
    credentials = next;
    round += 1;
  }
}

/** A URL's user name or password, percent-decoded. A run of escapes that does not decode
 * (`%zz`, or bytes that are not UTF-8) stays as written. */
export function decodeUserinfo(text: string): string {
  return text.replace(/(?:%[0-9a-f]{2})+/gi, (run) => {
    try {
      return decodeURIComponent(run);
    } catch {
      return run;
    }
  });
}

/** `step` with its user name and password decoded by `decodeUserinfo` and escaped again, so
 * that a consumer decoding with `decodeURIComponent` does not throw. */
export function withValidEscapes(step: string): string {
  const url = new URL(step);
  if (!url.username && !url.password) return step;
  url.username = encodeURIComponent(decodeUserinfo(url.username));
  url.password = encodeURIComponent(decodeUserinfo(url.password));
  return url.href;
}

/**
 * The `Basic` credentials of `proxy`'s URL, if it has a password. A user name alone sends
 * nothing. An empty password is sent only when `passwordState` is `present`. A user name
 * with a `:` in it throws.
 */
export function basicCredentials(proxy: URL, passwordState: PasswordState | null = null): string | undefined {
  if (!proxy.password && !(passwordState === 'present' && proxy.username)) return undefined;
  const user = decodeUserinfo(proxy.username);
  if (user.includes(':')) throw colonError();
  return `Basic ${Buffer.from(`${user}:${decodeUserinfo(proxy.password)}`).toString('base64')}`;
}

const colonError = () => new TypeError('a Basic user name cannot contain ":"');

/** What `basicAuth` asks its lookup for when a proxy answers CONNECT with `407 Basic`. */
export interface BasicAuthRequest {
  /** The proxy, its user name included. */
  proxy: URL;
  /** The CONNECT target, `host:port`, or a forwarded request's destination. */
  target: string;
  /** The proxy URL's user name, decoded; `null` when it has none. */
  username: string | null;
  /** Why the proxy URL has no password, or `present` when it has one; `null` where the
   * settings give no user name. */
  passwordState: PasswordState | null;
  /** The challenge's `realm`, `null` when it names none. */
  realm: string | null;
  /** The context's `signal`: a prompt can close when it aborts. */
  signal: AbortSignal;
  /** The context's `forwarded`: the realm of a forwarded request's `407` may be the origin's. */
  forwarded: boolean;
}

/** A password for the proxy URL's user name, or a user name and password. */
export type BasicCredentials = string | { username: string; password: string };

export interface Challenge {
  /** The scheme, lower-cased. */
  scheme: string;
  token68?: string;
  /** The parameters by lower-cased name, quoted values unquoted; the first of a repeated name. */
  params: Map<string, string>;
}

const TOKEN68 = /^([A-Za-z0-9._~+/-]+=*)\s*(?:,|$)/;
const PARAM = /(?:^|[\s,])([^\s=,]+)\s*=\s*(?:"((?:[^"\\]|\\.)*)"|([^\s,]*))/g;

export function parseChallenge(text: string): Challenge {
  const [, scheme = '', rest = ''] = /^([^\s,]*)\s*([\s\S]*)$/.exec(text.trim()) ?? [];
  const params = new Map<string, string>();
  const token68 = TOKEN68.exec(rest)?.[1];
  if (token68 !== undefined) return { scheme: scheme.toLowerCase(), token68, params };
  for (const [, name, quoted, plain] of rest.matchAll(PARAM)) {
    const key = name.toLowerCase();
    if (!params.has(key)) params.set(key, quoted === undefined ? plain : quoted.replace(/\\(.)/g, '$1'));
  }
  return { scheme: scheme.toLowerCase(), params };
}

function checkSpn(spn: unknown): string {
  if (typeof spn !== 'string' || spn === '') {
    throw Object.assign(new TypeError(`spn is a non-empty string, not ${JSON.stringify(spn)}`), {
      code: 'ERR_INVALID_ARG_VALUE',
    });
  }
  return spn;
}

const findChallenge = (challenges: string[], scheme: string): Challenge | undefined =>
  challenges.map(parseChallenge).find((challenge) => challenge.scheme === scheme);

/**
 * Answers `407 Basic` with what `lookup` returns, as a keychain or a prompt would supply
 * it. `lookup` runs only when a proxy asks for Basic, once for each tunnel, so a store that
 * asks the user for consent asks only then. Tunnels opened at once each run it: a `lookup`
 * that asks once keeps its own answer. `undefined` gives up, and the request fails with the
 * 407. A 407 after the answer is not answered again: the proxy refused those credentials,
 * and sending them again would count as another failed login. A proxy URL with a password
 * sends its own `Basic` first, and `lookup` answers the 407 to that: a `lookup` that returns
 * the same pair sends it a second time. A user name with a `:` in it throws, as Basic cannot
 * carry one (RFC 7617).
 */
export function basicAuth(
  lookup: (request: BasicAuthRequest) => BasicCredentials | undefined | Promise<BasicCredentials | undefined>,
): ProxyAuth {
  return {
    start(proxy, target, { passwordState, signal, forwarded }) {
      let answered = false;
      return {
        async respond(challenges) {
          const challenge = findChallenge(challenges, 'basic');
          if (answered || challenge === undefined) return undefined;
          answered = true;
          const username = proxy.username ? decodeUserinfo(proxy.username) : null;
          const found = await lookup({
            proxy,
            target,
            username,
            passwordState,
            realm: challenge.params.get('realm') ?? null,
            signal,
            forwarded,
          });
          if (found === undefined || found === null) return undefined;
          const user = typeof found === 'string' ? username : found.username;
          const password = typeof found === 'string' ? found : found.password;
          if (user === null) {
            throw new TypeError('basicAuth: the proxy URL names no user; return { username, password }');
          }
          if (typeof user !== 'string' || typeof password !== 'string') {
            throw new TypeError('basicAuth: lookup must return a password string or { username, password } strings');
          }
          if (user.includes(':')) throw new TypeError('basicAuth: a Basic user name cannot contain ":"');
          return `Basic ${Buffer.from(`${user}:${password}`).toString('base64')}`;
        },
      };
    },
  };
}

export interface NegotiateAuthOptions {
  /** `'spnego'` (the default) lets Windows fall back to NTLM inside SPNEGO when Kerberos
   * cannot be used. NTLM takes a second round trip on the same connection, so it fails with
   * a proxy that closes the connection after its 407.
   * `'kerberos'` sends only a Kerberos token, so NTLM is not sent. A proxy that cannot take
   * Kerberos then fails the request. */
  mechanism?: NegotiateMechanism;
  /** The `kerberos` package, for a bundle that cannot load an optional dependency by
   * name. Default: `import('kerberos')` when a proxy first asks. */
  kerberos?: KerberosModule;
  /** The proxy's service principal, in the form the platform takes: `HTTP/host` for SSPI on
   * Windows, `HTTP@host` for GSSAPI elsewhere. A function is called with each proxy; a
   * string names one principal for every proxy. Default: the proxy URL's host name, without
   * brackets or port and without a DNS lookup. SSPI uses that name as given. A proxy reached
   * by an IP address or a short name (a PAC script can give one) needs its principal's name
   * here. */
  spn?: string | ((proxy: URL) => string);
}

/**
 * Answers a `407 Negotiate` through the optional `kerberos` package, as `spn` or else
 * `HTTP/<proxy host>` on Windows and `HTTP@<proxy host>` elsewhere. Each tunnel has one
 * security context. A `407` that carries the proxy's token is answered with the context's
 * next token, on the same connection only. Kerberos finishes in one round trip, and NTLM
 * inside SPNEGO in two. A bare `Negotiate` after a token was sent means the proxy refused
 * it, and is not answered.
 */
export function negotiateAuth({ mechanism = 'spnego', kerberos, spn: given }: NegotiateAuthOptions = {}): ProxyAuth {
  if (mechanism !== 'spnego' && mechanism !== 'kerberos') {
    throw Object.assign(new TypeError(`mechanism is 'spnego' or 'kerberos', not ${JSON.stringify(mechanism)}`), {
      code: 'ERR_INVALID_ARG_VALUE',
    });
  }
  if (given !== undefined && typeof given !== 'function') checkSpn(given);
  return {
    start(proxy) {
      const spn =
        given === undefined
          ? proxySpn(proxy.hostname.replace(/^\[|\]$/g, ''))
          : checkSpn(typeof given === 'function' ? given(proxy) : given);
      let client: KerberosClient | null = null;
      return {
        async respond(challenges, sameConnection) {
          const challenge = findChallenge(challenges, 'negotiate');
          if (challenge === undefined) return undefined;
          const token = challenge.token68 ?? '';
          let answer: string;
          if (client === null) {
            if (token) return undefined;
            client = await negotiateClient(spn, mechanism, kerberos);
            answer = await negotiateStep(spn, client, '');
          } else {
            if (!token || !sameConnection || client.contextComplete) return undefined;
            answer = await negotiateStep(spn, client, token);
          }
          return answer === 'Negotiate ' ? undefined : answer;
        },
      };
    },
  };
}
