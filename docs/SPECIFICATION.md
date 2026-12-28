# HTTPS Plus profile specification — HP/0.1

Status: experimental project specification, December 2026. Not an RFC, IANA registration, formal security proof, or replacement protocol. Capitalized MUST/MUST NOT/SHOULD describe profile requirements, not Internet standards changes.

## 1. Interoperability

A conforming endpoint MUST use the existing `https` URI scheme and TLS over TCP. No custom magic, ALPN identifier, handshake, cipher, HTTP method, URL port or DNS record is registered. The reference gateway supports HTTP/1.1 only and advertises ALPN http/1.1. Clients that lack TLS 1.3 cannot use it. Clients without ALPN may use HTTP/1.1 after TLS establishment; the probe requires negotiated ALPN.

## 2. TLS

* MUST allow TLS 1.3 only, verify chain and name on clients, and rely on a maintained TLS library.
* MUST NOT send or accept 0-RTT application data. Server MUST issue zero TLS 1.3 session tickets. This disables TLS 1.3 ticket-based resumption in this implementation; it is a performance/security tradeoff.
* MUST NOT manually define cipher algorithms, key exchange, key derivation or certificate validation. The reference uses the rustls ring provider's supported TLS 1.3 algorithms and implementation defaults; this does not assert FIPS validation or post-quantum security.
* MUST NOT implement a plaintext listener or TLS downgrade fallback.
* MUST load certificate/key before binding. Certificate chain, names and lifetime MUST be verified by connecting clients. Loading does not establish a valid publicly trusted deployment.

## 3. Profiles

| Property | public | mutual |
| --- | --- | --- |
| Server authentication | required | required |
| Client certificate | not requested | required and chain-validated against configured CA |
| Client CA file | forbidden | required |
| Fallback to public | n/a | forbidden |

Deploy profiles as independent listeners. Mutual mode trusts all eligible client certificates under its configured trust anchors; it is a coarse access gate. Revocation, principal extraction and per-resource authorization are out of scope.

## 4. HTTP policy

Accept HTTP/1.1 origin-form request targets only. Reject absolute, authority, asterisk and double-leading-slash forms. Require exactly one Host equal to configured authority ignoring ASCII case (including non-default port where applicable). Do not use Host to choose an upstream. Methods: GET, HEAD, POST, PUT, PATCH, DELETE, OPTIONS. Reject upgrades, expectations, GET/HEAD bodies, announced trailers and visible inconsistent framing fields. Hyper owns wire parsing; the gateway is not a custom HTTP parser.

Before forwarding, fully read requests within body and time bounds; reject actual trailers. Remove connection-nominated fields and known hop-by-hop fields as defined in RFC 9110; do not forward input content length or transfer coding. Serialize a fresh HTTP request with an explicit fixed upstream Host and the controlled X-Forwarded-Proto and X-Forwarded-Host fields. Drop client-provided Proxy, Forwarded, X-Forwarded-*, X-Real-IP, X-HTTPS-Plus-* and Via. The gateway generates Via: 1.1 https-plus. Applications MUST NOT infer any trusted client identity from other arbitrary headers.

The backend MUST be a fixed, literal loopback IP address on a different nonzero port. It MUST be trusted and not reachable from untrusted networks. No DNS resolution, redirect following, CONNECT or retry is performed. Redirect responses are returned (not followed). The upstream HTTP hop is not encrypted; it shares the host trust boundary.

Upstream responses MUST be fully read within body/time limits; reject upgrade or trailer responses, and sanitize before reserialization. Content-Length is regenerated for buffered bodies; valid representation lengths are preserved for HEAD/304 when not connection-nominated (excluding 204). Advanced HTTP semantics still require application-specific compatibility testing.

## 5. Security headers and local routes

On responses constructed by the gateway service (including policy rejections), emit:

```http
Strict-Transport-Security: max-age=31536000
X-Content-Type-Options: nosniff
Referrer-Policy: no-referrer
X-HTTPS-Plus-Profile: 0.1; public
Connection: close
```

HSTS age is configurable (300–31536000 seconds); the laboratory configs use 300. No includeSubDomains/preload is asserted. HSTS is a user-agent policy, not a TLS upgrade for arbitrary API clients or a first-visit guarantee. Protocol parser errors and failed TLS handshakes may not receive service-generated headers. The profile header is informational, not signed; downstream applications may need CSP, cookie controls and cross-origin protections.

Reserve `/_https_plus/health` and `/_https_plus/policy` for GET/HEAD with no body; in demo mode reserve `/` as well. Health reports only listener liveness. Policy identity is project-local, not registered under /.well-known. Local JSON and error responses use Cache-Control: no-store. In mutual mode every route requires a client certificate before HTTP processing.

Example JSON:

```json
{
  "implementation": "https-plus",
  "profile_version": "0.1",
  "profile": "public",
  "tls": "TLS 1.3 only",
  "http": "HTTP/1.1",
  "early_data": false,
  "session_tickets": false,
  "client_certificate_required": false
}
```

## 6. Resource and observability requirements

| Fixed limit | Value |
| --- | ---: |
| TLS handshake | 5 s |
| HTTP header read | 5 s |
| request body read | 10 s |
| upstream entire operation | 10 s |
| connection lifetime, including handshake | 30 s |
| HTTP parser buffer ceiling | 32 KiB |
| max parsed header fields | 64 |
| connections by default | 64 |
| request body default | 1 MiB |
| response body default | 4 MiB |

Accept at most the configured number of active connections; close additional connections without processing. Only one transaction per connection. Each body is bounded separately; buffering/copy overhead and TLS buffers mean these limits are not a precise process-memory bound. Use operating-system limits and load tests to set budgets. Status-level service logging avoids URIs, bodies, request headers, client certificates and key material; metadata still needs retention policy.

## 7. Verification and evolution

A single successful probe checks only one negotiated, authenticated TLS connection and selected HTTP behavior. Negative tests are necessary to verify unsupported versions, trust failures, forbidden requests and limits. The policy JSON cannot certify the remote implementation. Changes to required behavior increment the profile version; existing clients must not interpret an unknown version as equivalent.

## 8. Source references

- [RFC 8446 — TLS 1.3](https://www.rfc-editor.org/rfc/rfc8446), notably early data replay considerations in section 8 and Appendix E.5.
- [RFC 9325 — Secure Use of TLS and DTLS](https://www.rfc-editor.org/rfc/rfc9325).
- [RFC 6797 — HTTP Strict Transport Security](https://www.rfc-editor.org/rfc/rfc6797).
- [RFC 9110 — HTTP Semantics](https://www.rfc-editor.org/rfc/rfc9110), notably section 7.6.1.
- [RFC 9112 — HTTP/1.1](https://www.rfc-editor.org/rfc/rfc9112).
- [rustls ServerConfig](https://docs.rs/rustls/latest/rustls/server/struct.ServerConfig.html).
- [Hyper HTTP/1 server builder](https://docs.rs/hyper/latest/hyper/server/conn/http1/struct.Builder.html).
- [Tokio Rustls](https://docs.rs/tokio-rustls/).
