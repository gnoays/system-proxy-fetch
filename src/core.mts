import native from 'proxy-watch';
import type { PacPolicy, PasswordState as ProxyWatchPasswordState, Rejected, Route, RouteOptions, Snapshot, SnapshotJson, Watcher } from 'proxy-watch';
import { decodeUserinfo } from './auth.mjs';
import { PAC_TIMEOUT, fetchPac } from './pacfetch.mjs';

export type { PacPolicy, Route, Snapshot } from 'proxy-watch';

export interface RoutesOptions {
  /** Who runs a PAC configuration, as for `Snapshot.route`: `'auto'` (the default) runs the
   * OS's engine where it has one, else QuickJS; `'none'` runs none. With `'auto'` or
   * `'quickjs'`, a script that the configuration names by URL and the OS's engine does not
   * run is fetched for QuickJS. The fetch goes direct, once per change to the settings. A
   * fetch that fails is tried again by the next request. A script that fails to run is
   * fetched again 5 s after it was fetched. */
  pac?: 'none' | 'native' | 'quickjs' | 'auto';
  /** Watch the settings (the default), or read them once. With `precedence: 'only'` the
   * default is to read once, as there are no OS settings to watch. */
  watch?: boolean;
  /** The variables to read `*_proxy` from; `process.env` when absent. */
  env?: Record<string, string | undefined>;
  /** As for `proxy-watch`'s `read()`. `'only'` reads no OS settings: the configuration is
   * `env`'s alone, or `autoConfig`'s, and is the same on every machine. Needs a
   * `proxy-watch` release that accepts it; a release that does not throws
   * `ERR_INVALID_ARG_VALUE`. */
  precedence?: 'before-system' | 'after-system' | 'ignore' | 'only';
  /** As for `proxy-watch`'s `read()`: with `precedence: 'only'` alone, a PAC configuration
   * of the caller's, the script's URL or the script itself. A URL is fetched as one the
   * settings name is. */
  autoConfig?: { url: string; script?: never } | { script: string; url?: never };
  /** Also re-read the settings on this interval, as for `proxy-watch`'s `watch()`; unused
   * with `watch: false`. Without it, a Flatpak or Snap sandbox keeps the first settings it
   * reads, and so does a Linux process that cannot open the D-Bus session bus. */
  pollIntervalMs?: number;
  /** As for `Snapshot.route`: a PAC body run in place of the configuration's. */
  script?: string;
  /** As for `Snapshot.route`: let the OS discover a script by WPAD. */
  wpad?: boolean;
  /** As for `Snapshot.route`: what QuickJS runs a script under. Its defaults answer as if
   * off every network, so a script that chooses a proxy by network goes direct. */
  policy?: PacPolicy;
  /** Destinations sent direct whatever the settings say, in `no_proxy`'s grammar
   * (`localhost,127.0.0.1,.corp.example,10.0.0.0/8`), checked before them, so a bypassed
   * destination fetches and runs no PAC script. It adds to the settings' own exclusions;
   * loopback goes direct only when listed, as some desktops' settings do not exclude it.
   * For destinations the application itself sends direct: it overrides a policy that would
   * route them through a proxy. Needs a `proxy-watch` release that accepts it. A release that
   * does not, or an entry that does not parse, throws `ERR_INVALID_ARG_VALUE`. */
  bypass?: string;
}

const ROUTES_KEYS: { [K in keyof RoutesOptions]-?: true } = {
  pac: true,
  watch: true,
  env: true,
  precedence: true,
  autoConfig: true,
  pollIntervalMs: true,
  script: true,
  wpad: true,
  policy: true,
  bypass: true,
};

export const ROUTES_OPTIONS = Object.keys(ROUTES_KEYS) as (keyof RoutesOptions)[];

export function splitRoutesOptions<T extends RoutesOptions>(options: T): [RoutesOptions, Omit<T, keyof RoutesOptions>] {
  const picked: Record<string, unknown> = {};
  const others: Record<string, unknown> = { ...(options as object) };
  for (const key of ROUTES_OPTIONS) {
    picked[key] = others[key];
    delete others[key];
  }
  return [picked as RoutesOptions, others as Omit<T, keyof RoutesOptions>];
}

export function checkRoutesAlone(routes: unknown, routesOptions: RoutesOptions): void {
  if (routes == null) return;
  const name = Object.entries(routesOptions).find(([, value]) => value !== undefined)?.[0];
  if (name !== undefined) {
    throw Object.assign(new TypeError(`${name} is an option of the watcher, which routes replaces; give it to that Routes`), {
      code: 'ERR_INVALID_ARG_VALUE',
    });
  }
}

export function checkProxyAuth(proxyAuth: unknown): void {
  if (proxyAuth != null && typeof (proxyAuth as { start?: unknown }).start !== 'function') {
    throw Object.assign(new TypeError('proxyAuth is an object with a start method, as basicAuth() returns'), {
      code: 'ERR_INVALID_ARG_VALUE',
    });
  }
}

/**
 * Why a proxy's URL has no password, as the settings say. `absent`: none was given.
 * `not-read`: GNOME stores one that `proxy-watch` does not read. `in-keychain`: macOS keeps
 * it in the keychain, which `proxy-watch` does not open. `present` when the URL has it.
 */
export type PasswordState = ProxyWatchPasswordState;

const DEFAULT_PORTS: Record<string, number> = { http: 80, https: 443 };

const credentialKey = (host: string, port: number, username: string) =>
  `${host.replace(/^\[|\]$/g, '')}:${port}|${username}`;

function stepKey(step: string): string | null {
  if (step === 'direct') return null;
  const url = new URL(step);
  if (!url.username) return null;
  const scheme = schemeOf(step);
  const port = url.port ? Number(url.port) : (DEFAULT_PORTS[scheme] ?? 1080);
  return credentialKey(url.hostname, port, decodeUserinfo(url.username));
}

/** The `passwordState` of each proxy a snapshot's manual settings name with a user name,
 * keyed as `stepKey` keys a route step. A key whose entries disagree gets none. */
export function passwordStates(json: SnapshotJson | undefined): Map<string, PasswordState> {
  const states = new Map<string, PasswordState>();
  const proxies = json?.effective === 'manual' ? json.sources[0]?.settings.manual?.proxies : undefined;
  if (!proxies) return states;
  const disputed = new Set<string>();
  for (const entry of Object.values(proxies)) {
    if (entry.kind !== 'use' || entry.username === null || entry.passwordState === null) continue;
    const key = credentialKey(entry.host, entry.port, entry.username);
    const state = entry.passwordState;
    if (states.has(key) && states.get(key) !== state) disputed.add(key);
    states.set(key, state);
  }
  for (const key of disputed) states.delete(key);
  return states;
}

export type Speaks = (scheme: string) => boolean;

/**
 * A client's pools by key under the newest generation of the settings it has seen. A newer
 * generation, or `retireAll`, retires the pools in use: each goes to `retire` at once, and
 * to `idle` once no request holds it. A request that read an older snapshot uses the pools
 * in use.
 */
export class Pools<V> {
  #generation = 0;
  #current = new Map<string, V>();
  #retiring = new Set<V>();
  #leases = new Map<V, number>();
  #retiredAll = false;
  #retire: (pool: V) => void;
  #idle: (pool: V) => void;

  constructor({ retire = () => {}, idle }: { retire?: (pool: V) => void; idle: (pool: V) => void }) {
    this.#retire = retire;
    this.#idle = idle;
  }

  rotate(generation: number): void {
    if (generation <= this.#generation) return;
    this.#generation = generation;
    this.#retireCurrent();
  }

  /** After `retireAll`, a pool made here is retiring from the start. */
  get(key: string, make: () => V): V {
    if (this.#retiredAll) {
      const pool = make();
      this.#retiring.add(pool);
      return pool;
    }
    let pool = this.#current.get(key);
    if (pool === undefined) {
      pool = make();
      this.#current.set(key, pool);
    }
    return pool;
  }

  /** Counts a request on `pool`, and returns the function that ends it; calls after the
   * first do nothing. A request made on a retiring pool still counts. */
  lease(pool: V): () => void {
    this.#leases.set(pool, (this.#leases.get(pool) ?? 0) + 1);
    let ended = false;
    return () => {
      if (ended) return;
      ended = true;
      const left = this.#leases.get(pool)! - 1;
      if (left > 0) {
        this.#leases.set(pool, left);
        return;
      }
      this.#leases.delete(pool);
      if (this.#retiring.has(pool)) this.#idle(pool);
    };
  }

  release(pool: V): boolean {
    return this.#retiring.delete(pool);
  }

  retireAll(): void {
    this.#retiredAll = true;
    this.#retireCurrent();
  }

  take(): V[] {
    const all = [...this.#current.values(), ...this.#retiring];
    this.#current.clear();
    this.#retiring.clear();
    return all;
  }

  #retireCurrent(): void {
    const old = [...this.#current.values()];
    this.#current.clear();
    for (const pool of old) this.#retiring.add(pool);
    for (const pool of old) {
      this.#retire(pool);
      if (!this.#leases.has(pool)) this.#idle(pool);
    }
  }
}

export const closedError = (client: string) =>
  Object.assign(new Error(`the ${client} is closed`), { code: 'ERR_PROXY_CLOSED' });

export class Inflight {
  #count = 0;
  #waiting: (() => void)[] = [];

  /** Counts a request, and returns the function that ends it; calls after the first do nothing. */
  begin(): () => void {
    this.#count += 1;
    let ended = false;
    return () => {
      if (ended) return;
      ended = true;
      this.#count -= 1;
      if (this.#count === 0) for (const resolve of this.#waiting.splice(0)) resolve();
    };
  }

  get busy(): boolean {
    return this.#count > 0;
  }

  drained(): Promise<void> {
    return this.#count === 0 ? Promise.resolve() : new Promise((resolve) => this.#waiting.push(resolve));
  }
}

const SPECIAL_SCHEMES = new Set(['ftp:', 'file:', 'http:', 'https:', 'ws:', 'wss:']);

/** The route names nothing this client can take, or is a PAC script that no PAC engine ran
 * or that could not be fetched. The client does not fall back to direct. */
export class RouteError extends Error {
  readonly code = 'ERR_PROXY_ROUTE';

  constructor(message: string, options?: ErrorOptions) {
    super(message, options);
    this.name = 'RouteError';
  }
}

export const isWebSocket = (upgrade: unknown): boolean =>
  /(?:^|,)\s*websocket\s*(?:,|$)/i.test(String(upgrade ?? ''));

/** The URL of a request for `path` to `origin`, joined as written rather than resolved as a
 * reference. `*` (`OPTIONS *`) is the origin itself. */
export function requestUrl(origin: string, path: string): string {
  if (path === '*') return origin;
  return origin + (path.startsWith('/') ? path : `/${path}`);
}

const MAX_TIMER_MS = 2 ** 31 - 1;

export function checkTimeout(name: string, value: number): number {
  if (typeof value !== 'number' || !Number.isFinite(value) || value <= 0 || value > MAX_TIMER_MS) {
    throw Object.assign(new RangeError(`${name} must be a number of milliseconds above 0 and at most ${MAX_TIMER_MS}`), {
      code: 'ERR_INVALID_ARG_VALUE',
    });
  }
  return value;
}

export const CONNECT_CODES: ReadonlySet<string> = new Set([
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
]);

export const answeredFailures = new WeakSet<object>();

/** Whether `error` carries one of `codes`, itself or as its `cause`. An `AggregateError`, from
 * connecting to each address of a name in turn, counts when any of its attempts does. */
export const isConnectError = (error: any, codes: ReadonlySet<string> = CONNECT_CODES): boolean =>
  !(error && answeredFailures.has(error)) &&
  (codes.has(error?.code) ||
  codes.has(error?.cause?.code) ||
  (Array.isArray(error?.errors) && error.errors.some((item: unknown) => isConnectError(item, codes))));

export const schemeOf = (step: string): string => step.split('://', 1)[0].toLowerCase();

/** The steps of `route` this client can take, in order. Throws `RouteError` for a PAC
 * configuration no engine ran, and for a route none of whose proxies the client speaks. */
export function usableSteps(route: Route, speaks: Speaks): string[] {
  if (route.kind !== 'steps') {
    throw new RouteError(`the configuration is ${route.kind} and no PAC engine ran it`);
  }
  const usable = route.steps.filter((step) => step === 'direct' || speaks(schemeOf(step)));
  if (usable.length < route.steps.length && usable.every((step) => step === 'direct')) {
    const schemes = [...new Set(route.steps.filter((step) => step !== 'direct').map(schemeOf))].sort().join(', ');
    throw new RouteError(`this client speaks none of the proxies the route names: ${schemes}`);
  }
  return usable;
}

const REREADS = 2;

const PAC_RETRY_MS = 5_000;

interface FetchedScript {
  generation: number;
  url: string;
  fetchedAt: number;
  unusable: boolean;
  body: Promise<string>;
}

type ProbePrecedence = 'only' | 'before-system';

function checkBypass(bypass: unknown): void {
  if (typeof bypass !== 'string') {
    throw Object.assign(new TypeError(`bypass is a string in no_proxy's grammar, not ${typeof bypass}`), {
      code: 'ERR_INVALID_ARG_VALUE',
    });
  }
}

export function variableRejection({ kind, source, key, value }: Rejected): string[] {
  return source === 'environment-variable' ? [`${kind} from ${key}: ${value}`] : [];
}

let variablesWarned = false;
function warnUnusableVariables(snapshot: Snapshot): void {
  if (variablesWarned) return;
  const unusable = snapshot.diagnostics().rejected.flatMap(variableRejection);
  if (unusable.length === 0) return;
  variablesWarned = true;
  process.emitWarning(`a *_proxy value that does not parse: ${unusable.join('; ')}`, {
    code: 'SYSTEM_PROXY_FETCH_UNUSABLE_VARIABLE',
  });
}

/**
 * The snapshot to route by, kept current by a `proxy-watch` watcher, and its generation,
 * which moves on each change. A failed re-read keeps the snapshot before it in use and is
 * kept in `error` until the next change; a watch that stops on its own leaves its last
 * error there for good.
 */
export class Routes {
  pac: NonNullable<RoutesOptions['pac']>;
  generation = 0;
  error: Error | null = null;
  #snapshot: Snapshot;
  #watcher: Watcher | null = null;
  #routeOptions;
  #bypass: RouteOptions | undefined;
  #states: { generation: number; states: Map<string, PasswordState> } | null = null;
  #script: FetchedScript | null = null;
  #closed = new AbortController();

  constructor({
    pac = 'auto',
    env,
    precedence,
    watch = precedence !== 'only',
    autoConfig,
    pollIntervalMs,
    script,
    wpad,
    policy,
    bypass,
  }: RoutesOptions = {}) {
    this.pac = pac;
    this.#routeOptions = { pac, script, wpad, policy, ...(bypass !== undefined && { bypass }) };
    const probe: ProbePrecedence = precedence === 'only' ? 'only' : 'before-system';
    if (bypass !== undefined) {
      checkBypass(bypass);
      this.#bypass = { bypass };
    }
    if (bypass !== undefined || pac !== 'auto' || script !== undefined || wpad !== undefined || policy !== undefined) {
      native
        .readSync({ env: { all_proxy: 'http://options.invalid' }, precedence: probe })
        .route('http://options.invalid/', this.#routeOptions);
    }
    if (autoConfig !== undefined && precedence !== 'only') {
      throw Object.assign(new TypeError("autoConfig is taken with precedence 'only' alone"), {
        code: 'ERR_INVALID_ARG_VALUE',
      });
    }
    if (watch) {
      if (precedence === 'only') {
        throw Object.assign(
          new TypeError("precedence 'only' reads no OS settings, so there is nothing to watch: read once instead"),
          { code: 'ERR_INVALID_ARG_VALUE' },
        );
      }
      this.#watcher = native.watchSync(
        (err, snapshot) => {
          if (err) {
            this.error = err;
            return;
          }
          this.#snapshot = snapshot!;
          this.error = null;
          this.generation += 1;
        },
        { env, precedence, pollIntervalMs },
      );
      this.#snapshot = this.#watcher.current();
    } else {
      this.#snapshot = native.readSync({
        env,
        precedence,
        ...(autoConfig !== undefined && { autoConfig }),
      });
    }
    warnUnusableVariables(this.#snapshot);
  }

  /** The snapshot to route by and its generation, read together. */
  current(): { snapshot: Snapshot; generation: number } {
    return { snapshot: this.#snapshot, generation: this.generation };
  }

  /**
   * `snapshot`'s route for `url`, off the event loop when a PAC engine runs. A route with
   * no PAC setting in it is answered on this thread, as `routeAsync` holds a libuv pool thread
   * that DNS lookups wait for.
   */
  async route(snapshot: Pick<Snapshot, 'route' | 'routeAsync'>, url: string): Promise<Route> {
    const route = snapshot.route(url, this.#bypass);
    if (this.pac === 'none' || route.kind === 'steps') return route;
    const answer = await snapshot.routeAsync(url, this.#routeOptions);
    if (answer.kind !== 'pac' || this.pac === 'native' || this.#routeOptions.script !== undefined) return answer;
    const fetched = this.#fetchScript(answer.pacUrl);
    const script = await fetched.body;
    try {
      return await snapshot.routeAsync(url, { ...this.#routeOptions, script });
    } catch (error) {
      fetched.unusable = true;
      throw error;
    }
  }

  #fetchScript(url: string): FetchedScript {
    const generation = this.generation;
    const kept = this.#script;
    if (
      kept?.generation === generation &&
      kept.url === url &&
      !(kept.unusable && Date.now() - kept.fetchedAt >= PAC_RETRY_MS)
    ) {
      return kept;
    }
    const signal = AbortSignal.any([this.#closed.signal, AbortSignal.timeout(PAC_TIMEOUT)]);
    const entry: FetchedScript = {
      generation,
      url,
      fetchedAt: Date.now(),
      unusable: false,
      body: fetchPac(url, signal).catch((error) => {
        if (this.#script === entry) this.#script = null;
        const parsed = URL.canParse(url) ? new URL(url) : null;
        const shown = parsed && SPECIAL_SCHEMES.has(parsed.protocol) ? parsed : null;
        if (shown?.username) shown.username = '***';
        if (shown?.password) shown.password = '***';
        if (shown) shown.search = shown.hash = '';
        throw new RouteError(`the PAC script${shown ? ` at ${shown}` : ''} could not be fetched`, shown ? { cause: error } : {});
      }),
    };
    this.#script = entry;
    return entry;
  }

  async steps(snapshot: Snapshot, url: string, speaks: Speaks): Promise<string[]> {
    return usableSteps(await this.route(snapshot, url), speaks);
  }

  /**
   * The steps of `url`'s route by the newest snapshot, and that snapshot's generation. A
   * change while the route is computed reads it again, up to `REREADS` times, whether the
   * older snapshot's route came out or failed.
   */
  async resolve(url: string, speaks: Speaks): Promise<{ steps: string[]; generation: number }> {
    for (let reread = 0; ; reread += 1) {
      const { snapshot, generation } = this.current();
      let steps: string[];
      try {
        steps = await this.steps(snapshot, url, speaks);
      } catch (error) {
        if (reread < REREADS && this.generation !== generation) continue;
        throw error;
      }
      if (reread === REREADS || this.generation === generation) return { steps, generation };
    }
  }

  /**
   * The `passwordState` the current settings give `step`'s proxy, or `null` where they
   * give none: `direct`, a step with no user name, or one a PAC script named.
   */
  passwordState(step: string): PasswordState | null {
    const key = stepKey(step);
    if (key === null) return null;
    if (this.#states?.generation !== this.generation) {
      this.#states = { generation: this.generation, states: passwordStates(this.#snapshot.toJSON()) };
    }
    return this.#states.states.get(key) ?? null;
  }

  close(): void {
    this.#closed.abort();
    this.#watcher?.close();
  }
}
