# Changelog

Notable changes to `system-proxy-fetch`, newest first. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the version numbers follow
[Semantic Versioning](https://semver.org/spec/v2.0.0.html). A release's tag is
`vX.Y.Z`, and its notes are its section here.

## [Unreleased]

## [0.2.0] - 2026-11-29

Depends on `proxy-watch` 0.3.0 or later. Breaking changes are under `### Changed (breaking)`.

### Changed (breaking)

- The `system-proxy-fetch/core` entry is removed. `Routes`, `RouteError` and their types
  come from every other entry, and `PacPolicy`, `Route` and `Snapshot` from `proxy-watch`.
- `PasswordState` takes `proxy-watch`'s names: `'present'`, `'absent'`, `'not-read'` and
  `'in-keychain'`.
- A route whose proxies the client does not speak, besides `direct`, fails with
  `RouteError` instead of going direct.
- `systemProxyAgent` throws `ERR_INVALID_ARG_VALUE` for an option it does not take
  (`requestTls`, `allowH2`, ...), and both clients do for a `proxyAuth` without `start`.
- `SystemProxyDispatcher` forwards a plain `http:` request on a pool of its own: a `407` to
  it is the response, not `UND_ERR_INVALID_ARG`.

### Added

- `system-proxy-fetch/fetch`: `systemProxyFetch()`, one `fetch` for Node and Bun.
- `system-proxy-fetch/bun`: `SystemProxyFetch`, Bun's own `fetch` routed the same way
  (Bun 1.4.3 or later, without SOCKS).
- Options `bypass`, `precedence: 'only'` with `autoConfig`, `answerForwarded407`, and
  `negotiateAuth({ spn })`.
- `signal` in the context `proxyAuth` gets and in `basicAuth`'s request.
- A `*_proxy` value that does not parse is warned of once, as
  `SYSTEM_PROXY_FETCH_UNUSABLE_VARIABLE`.
- A SOCKS step of `SystemProxyDispatcher` fails with `ERR_UNDICI_UNSUPPORTED` on an undici
  without the internal method it relies on.

### Fixed

- An `https:` request to an IP address through a SOCKS step of `SystemProxyDispatcher` no
  longer sends the address as the TLS server name, which Node 26 refused.
- `destroy()` closes a connection being opened through a SOCKS step, and fails a request
  still fetching its PAC script with `ERR_PROXY_CLOSED`. `close()` closes the watcher only
  once the requests under way have finished.
- `NTLM` and `Negotiate` start over on a new connection when the proxy closes the one the
  exchange was on.
- `systemProxyAgent`: an `https:` proxy is no longer offered the destination's client
  certificate, `socks4a` steps are left out of a route to an IPv6 address, and the `proxy`
  event masks a SOCKS proxy's credentials.
- `SystemProxyDispatcher`: `connections`, `pipelining` and the timeouts reach a forwarded
  `http:` request.
- A PAC fetch's `RouteError` masks the URL's user name and leaves out its query.
- `passwordState` is `null` where two manual entries disagree, not the last one's.
- A tunnel aborted while `proxyAuth` answers fails with the abort's reason.

## [0.1.0] - 2026-10-13

### Added

- `SystemProxyDispatcher` for `fetch` (undici) and `systemProxyAgent()` for `http.Agent`
  clients, which send each request where the operating system's proxy settings would:
  Windows, macOS, GNOME and KDE settings and PAC scripts, layered with `*_proxy`, through
  [proxy-watch](https://www.npmjs.com/package/proxy-watch).
- Proxy authentication through `proxyAuth`, with `basicAuth()` and `negotiateAuth()`
  (Kerberos, with the optional `kerberos` package) built in.
