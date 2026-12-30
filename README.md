# HTTPS Plus

**An experimental open HTTPS hardening profile and Rust reference gateway.**

**Status: v0.1.0 source preview — not audited, not an IETF standard, not production-ready.**

HTTPS Plus keeps the existing `https://` scheme and standard TLS/HTTP wire formats. The project does not invent a cipher, certificate format or handshake. It defines a deliberately restrictive, testable deployment profile and implements a gateway with rustls, Tokio and Hyper.

[Deutsch: vollständiges Handbuch](docs/HANDBUCH-DE.md) · [Specification](docs/SPECIFICATION.md) · [Threat model](docs/THREAT-MODEL.md) · [Operations](docs/OPERATIONS.md) · [Validation](docs/VALIDATION.md)

## Architecture

![HTTPS request through HTTPS Plus to the optional loopback backend](https://github.com/Brunoido90/https-plus/raw/c4ca1135dfc5709af5bb1e1aeb643b1d11e5a0f9/docs/https-plus-flow.svg)

```text
 HTTPS client                       HTTPS Plus                 application (optional)
 + certificate trust          +------------------+       +---------------------+
 |                           | TLS 1.3 only     |       | fixed loopback      |
 +--- TLS 1.3 / HTTP/1.1 ---> | public or mTLS   | ----> | HTTP/1.1 backend    |
                             | request bounds   |       | no external target  |
                             | header policy    |       +---------------------+
                             +------------------+
```

### What is stricter?

| Feature | Ordinary HTTPS deployment | HTTPS Plus 0.1 profile |
| --- | --- | --- |
| TLS version | Depends on server policy | TLS 1.3 only |
| Early data | May be enabled | Disabled; no TLS 1.3 session tickets |
| Client certificates | Usually optional | Required in the separate mutual profile |
| HTTP policy | Deployment-dependent | HTTP/1.1, exact configured Host, no tunneling/upgrades |
| Browser headers | Deployment-dependent | HSTS, nosniff and no-referrer on service responses |
| Resource use | Deployment-dependent | Bounded connections, headers, bodies and timeouts |
| Inspection | External tools vary | JSON configuration check, verified TLS probe, negative test suite |

A well-configured existing HTTPS service can already meet many or all of these conditions. This is an opinionated profile, not stronger encryption than correctly configured TLS 1.3.

## Quick start (Linux/macOS or WSL)

Requirements: stable Rust/Cargo from [rustup](https://rustup.rs/), Git, OpenSSL 1.1.1+ (OpenSSL 3 recommended), curl with a TLS 1.3-capable backend, Python 3 for test scripts, and a native build toolchain (on Debian/Ubuntu: `build-essential`).

Extract or clone the repository and enter its root.

```bash
bash scripts/dev-pki.sh
cargo generate-lockfile
cargo fmt --all
cargo build --locked
cargo run --locked -- check --config config/public.toml
cargo run --locked -- serve --config config/public.toml
```

In another terminal:

```bash
curl --cacert certs/server-ca.pem https://localhost:8443/_https_plus/policy

cargo run --locked -- probe \
  --connect 127.0.0.1:8443 --server-name localhost \
  --authority localhost:8443 --ca certs/server-ca.pem
```

The development CA is trusted **for this command only**. Do not install it globally or disable certificate verification. The keys are generated locally, excluded from Git and short-lived.

### Mutual TLS

Start a separate listener, requiring a client certificate:

```bash
cargo run --locked -- serve --config config/mutual.toml
```

Then:

```bash
curl --cacert certs/server-ca.pem \
  --cert certs/client.pem --key certs/client.key \
  https://localhost:8444/_https_plus/policy
```

Without a trusted client certificate, the connection must fail. Client certificate trust grants access to the listener, not fine-grained user authorization. Use a separate, narrowly controlled client CA.

### Reverse proxy for an existing application

Run the example backend, only on loopback:

```bash
python3 examples/echo_backend.py 9000
```

Uncomment `upstream = "127.0.0.1:9000"` in `config/public.toml`, restart HTTPS Plus, and try:

```bash
curl --cacert certs/server-ca.pem https://localhost:8443/hello
```

The gateway connects only to one explicitly configured literal loopback address, never a destination chosen by clients. The final hop is plain HTTP on the same host; the backend must be protected from direct external access.

### Validate

```bash
cargo fmt --all -- --check
cargo clippy --locked --all-targets
cargo test --locked --all-targets
cargo build --locked
bash scripts/smoke-test.sh target/debug/https-plus
cargo install cargo-audit --locked
cargo audit
cargo build --locked --release
```

The CI workflow repeats these checks on GitHub Actions. The delivered source preview has no generated Cargo.lock because the creation environment had no Rust toolchain. Generate and review it, then commit it with the formatted code before any public release. Do not treat the existence of CI as evidence that CI passed.

## Config and CLI

- `https-plus serve --config config/public.toml`: starts the gateway.
- `https-plus check --config config/public.toml`: validates constraints and loads TLS credentials without binding.
- `https-plus probe --connect … --server-name … --authority … --ca …`: authenticates one TLS connection using a caller-supplied CA, requests the policy endpoint, checks selected headers and reports observations separately from server claims. Add `--client-cert` and `--client-key` for mutual.
- `GET /_https_plus/health`: gateway liveness only, not backend readiness.
- `GET /_https_plus/policy`: self-reported configuration profile. Not attestation.

TLS certificate paths are PEM, relative to the configuration file. Public and mutual profiles are distinct; no client certificate fallback in mutual mode.

## Non-goals and limits

HTTP/1.1 only; one request per connection; no HTTP/2, HTTP/3, QUIC, WebSockets, CONNECT, arbitrary proxying, streaming, trailers, automatic ACME, revocation checks, compression management or distributed rate limiting. Bodies are buffered up to configured limits; do not deploy for large downloads or streaming. The gateway is not a WAF, identity provider, secure application framework, CDN, DDoS filter, post-quantum protocol or compliance certification.

## Release and participation

Read [CONTRIBUTING.md](CONTRIBUTING.md), [SECURITY.md](SECURITY.md), and [the release gate](docs/VALIDATION.md). This preview proposes Apache-2.0 as the project license; confirm ownership and license before publishing.

