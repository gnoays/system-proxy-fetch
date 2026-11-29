# system-proxy-fetch

`fetch` and `http.Agent` that go through the proxy the operating system is set to use, with
no configuration: Windows, macOS, GNOME and KDE settings and PAC scripts, layered with
`*_proxy`. Built on [proxy-watch](https://www.npmjs.com/package/proxy-watch).

```sh
npm install system-proxy-fetch
```

## Usage

### fetch

```js
import { SystemProxyDispatcher } from 'system-proxy-fetch';

const dispatcher = new SystemProxyDispatcher();
await fetch('https://example.com/', { dispatcher });
```

`setGlobalDispatcher(dispatcher)` from undici applies it to every `fetch`.

### http.Agent

```js
import https from 'node:https';
import { systemProxyAgent } from 'system-proxy-fetch/agent';

const agent = systemProxyAgent();
https.get('https://example.com/', { agent });
```

Also for node-fetch (`{ agent }`) and axios (`{ httpAgent: agent, httpsAgent: agent, proxy: false }`).

### Node and Bun alike

```js
import { systemProxyFetch } from 'system-proxy-fetch/fetch';

const { fetch, close } = systemProxyFetch();
await fetch('https://example.com/');
```

It takes only the options both runtimes have, and fails as Node's `fetch` does: a
`TypeError` whose `cause` is the error.

### Settings of your own

```js
const dispatcher = new SystemProxyDispatcher({
  precedence: 'only', // no OS settings: the same routes on every machine
  env: { https_proxy: 'http://proxy.corp.example:8080' },
  bypass: 'localhost,127.0.0.1',
});
```

`bypass` sends destinations direct on top of any configuration; GNOME and KDE settings do
not exclude loopback.

## Behaviour

- A change to the settings applies from the next request; `*_proxy` is read once.
- A request the settings give no usable route fails with `RouteError` rather than going
  direct.
- A request's own `Proxy-Authorization` header fails it: credentials go in the proxy URL or
  `proxyAuth`, which also takes a keychain password and Kerberos (`negotiateAuth()`).
- PAC runs on the OS's engine on Windows and macOS, and on QuickJS on Linux, which answers
  as if off every network unless `policy` says where the machine is. WPAD needs
  `wpad: true`.
- `SystemProxyDispatcher` sends a destination's name to every SOCKS5 step, speaks no
  SOCKS4, and takes no SOCKS step to an IPv6 address. The `http.Agent` speaks `socks4` and
  `socks4a`, and looks the name up itself for `socks5://`.
- In a Flatpak or Snap sandbox, set `pollIntervalMs` to follow changes.

The type definitions carry the rest of each option.

## Runtimes

Node 22.19 or later. `systemProxyAgent` also works on Bun and Deno, whose built-in `fetch`
ignores `dispatcher`. On Deno, pass `SystemProxyDispatcher` to the `fetch` from
`npm:undici`. On Bun 1.4.3 or later, `SystemProxyFetch` from `system-proxy-fetch/bun` runs
Bun's own `fetch`, with `http` and `https` proxies and no SOCKS.

When bundling, mark `proxy-watch` external, and pass `kerberos` yourself:
`negotiateAuth({ kerberos })`.

## License

MIT OR Apache-2.0.
