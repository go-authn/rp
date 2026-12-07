# Changelog

## v0.8.0

- Requires `go-authn/harden` v0.4.0 (was v0.1.0) and `go-authn/oidc` v0.11.0
  (was v0.10.1). The redirect rule that guards discovery and key-set fetches
  is stricter: the name `localhost` (and `.localhost` names) is no longer
  treated as loopback, because RFC 8252 section 8.3 advises against it and
  RFC 6761 section 6.3 (item 2) lets an application treat such names as
  ordinary DNS names; only an IP literal (`127.0.0.1`, `[::1]`) is loopback.
  A redirect from https to http is refused, even to a loopback address. An
  issuer URL that relied on a `localhost` name over http must now use
  `127.0.0.1` or `[::1]`. This covers the discovered endpoints too, and only
  for `http://localhost` (and `http://*.localhost`) URLs; an `https://localhost`
  endpoint is still accepted. An `http://localhost` authorization or token
  endpoint now fails discovery, and an `http://localhost` end-session or
  revocation endpoint is dropped without an error. The loopback redirect URI the client listens on is unchanged.

## v0.7.1

- Discovery and the key set refuse a redirect that leaves https or loopback at
  EVERY hop, before the request is made, and stop at ten hops. Until now only
  the last URL was checked, so an https -> http -> https chain passed while the
  cleartext hop chose the document or the keys. The default client carries the
  check (`go-authn/harden/redirect`), and a client you pass is copied, never
  modified, with the check run before its own `CheckRedirect`. Depends on
  `github.com/go-authn/oidc` v0.10.1, which does the same for the key set. A
  caller's client allowing more than ten hops is now stopped at ten.

## v0.7.0

- A nil client (`Discover(ctx, nil, ...)`, a hand-built `Provider`) is now a
  client with a 30 s timeout, not `http.DefaultClient`, which has none: a
  discovery, token or key-set endpoint that never answered held the caller
  for ever (security audit 2026-12-04, follow-up). A client you pass is used as
  given. Depends on `github.com/go-authn/oidc` v0.10.0: the shared key-set
  fetch has its own 30 s deadline, tokens above 64 KiB are refused, and the
  caller's context is checked between candidate keys.

## v0.6.1

- Depends on `github.com/go-authn/oidc` v0.9.0 (was v0.4.3): a key set is
  refused above 64 keys and an RSA modulus above 8192 bits at load, so one
  forged token no longer costs seconds of verification; a key no longer checks
  tokens of another `alg`, and an ES key on the wrong curve for its `alg` is
  refused (oidc v0.8.0). No API change here.

## v0.6.0

- New package `rptest`: a fake OpenID provider (discovery, JWKS, authorization
  code with PKCE S256) with a field for each fault: bad signature, nonce,
  issuer, audience, expiry, `alg` none / HS256, `iss` response parameter, no
  S256, wrong discovery issuer, no ID token. Replaces go-vcs/forge's
  `internal/idptest`. No parser added, so no fuzz target.

## v0.5.1

- The https-or-loopback rule comes from `github.com/go-authn/harden/redirect`,
  shared with oidc, awscred, saml and wireguard. Loopback now also means
  `*.localhost`, in any letter case and with a trailing dot; an IPv6 zone is
  refused; the error names the scheme and host, no longer the whole URL (it may
  carry a secret). The refusal of every redirect on the token endpoint is
  unchanged.

## v0.5.0

Security audit 2026-11-21 (go-authn/rp#20).

- Loopback: `open` receives a single-use link on the loopback listener that
  redirects once to the authorization URL, so the state, nonce and PKCE
  challenge are no longer in the arguments of `open` / `xdg-open`, which any
  local user can read. Breaking for a caller whose `open` function inspects
  the URL it is given.
- VerifyID: an `azp` claim that is present must be this client's, with one
  audience as with several (OIDC Core §3.1.3.7). Such a token is now refused.
- A hand-built `Provider` (no HTTP client) uses `http.DefaultClient` instead of
  panicking.
- `Error.Error()` drops control characters from the provider's `error` and
  `error_description` and cuts each at 256 runes.
