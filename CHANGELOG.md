# Changelog

## 1.0.2 - 2026-12-26

### Fixed

- TypeScript now finds the CommonJS declarations for `require` and keeps the ES module declarations for imports.
- The README command line examples now use shell variables in place of `<verifier>` style placeholders.

## 1.0.1 - 2026-12-24

### Fixed

- Security: Endpoint audits refuse the Azure platform address `168.63.129.16`, the AS112 ranges `192.31.196.0/24` and `192.175.48.0/24`, the AMT range `192.52.193.0/24`, and the IPv6 AS112 range `2620:4f:8000::/48`.
- Security: Referer checks decode nested percent encoding up to a bounded depth before looking for OAuth secret parameter names, so forms such as `%2561ccess_token` cannot hide `access_token`.
- Hosts are checked as an IPv4 address and as an internal name again after IDNA mapping, and DNS names with a numeric label no longer fail.
- `3fff::/20` and `192.88.99.0/24` count as special purpose ranges.
- A supplied expected state, issuer, or code challenge that is not a string fails the audit. Scope options of the wrong type throw.
- A stored code challenge requires a verifier under every policy.
- Token request bodies are always read whole, and callback parameters with a question mark in a value are read correctly. Text with `:`, `/`, `?` or a backslash before the first `=` is read as a URL, also when its path holds an `&`. A path with an OAuth parameter or a secret behind an `&`, such as `/&code=x?` or `/&access_token?`, is refused.
- Referer checks look at every parameter name, whatever the value holds.
- `response_mode=fragment.jwt` is refused like `fragment`.
- Policies with `requirePar` accept a pushed request that carries only `client_id` and `request_uri`.
- Repeated and sequential state values are recognized at any length.
- The Arabic letter mark is treated as a bidi control.
- Redirect options given beside a custom policy keep the rest of that policy.
- Registration, device authorization, and backchannel authentication endpoints in discovery metadata are audited.
- The CLI refuses a repeated single value option.

## 1.0.0

Initial release.

- Exact canonical redirect URI matching and open redirect defenses
- RFC 7636 S256 PKCE generation and timing-safe verification
- High entropy state and nonce generation and verification
- Authorization request, callback, and token request firewalls
- RFC 9207 issuer validation and duplicate parameter detection
- OIDC discovery metadata validation with duplicate-key, numeric, UTF-8 byte, depth, and key-count limits
- HTTPS endpoint SSRF and cloud metadata defenses including ISATAP transition decoding
- Fail-closed bounded audit findings and encoded secret redaction
- Frozen strict, spa, confidential, and native policy presets
- Dual ESM and CommonJS builds with TypeScript declarations
- Security-focused command line interface
