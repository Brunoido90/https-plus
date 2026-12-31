# Adoption and operations guide

## 1. Deployment preconditions

Do not expose this experimental preview to real traffic until a competent security review, the release gate, integration/load testing and a rollback plan have passed. Existing mature HTTPS gateways are appropriate production defaults. Start in an isolated lab.

1. Install stable Rust, native build tools, OpenSSL and curl. Windows users can build the Rust binary natively, but the bash PKI/smoke scripts are written for Linux/macOS or WSL; Windows CI covers Rust tests and the build, not live gateway smoke tests.
2. Use the committed Cargo.lock; review dependency changes and run formatting, CI, dependency audit and the release build with --locked.
3. Set a real fully qualified authority such as api.example.org (ASCII/punycode). Use :port only when clients actually send that Host form.
4. Obtain a server certificate from an appropriate trusted CA or organizational PKI; provide leaf and intermediate chain in PEM order and an unencrypted PEM private key protected by OS permissions. Do not copy the development CA.
5. If using mutual mode, use a dedicated client CA with narrowly scoped issuance and short-lived client certificates. Keep signing keys elsewhere.
6. Put an existing application on a literal loopback IP and different port. Firewall off the application from external traffic. The backend must use correct Host/proto trust configuration, not trust client-supplied identities, and must be application-secure.
7. Run the gateway as a dedicated unprivileged account. Use a firewall/load balancer or OS socket mapping designed for your system. TLS termination by another reverse proxy changes this profile's authentication boundary; use TCP pass-through if the gateway must do mTLS.
8. Staged rollout; first low HSTS age and compatibility testing, then longer policy after confirming certificate renewal and long-term HTTPS availability. HSTS can cause lockout until cached max-age expires.

## 2. Config reference

All paths relative to TOML location, absolute paths also allowed. Unknown keys are rejected.

| Field | Type / meaning |
| --- | --- |
| bind | required IP:port for listening (loopback sample) |
| authority | required DNS name or IP, optional nonzero port; exact Host match |
| certificate | required PEM server chain path |
| private_key | required PEM private key path |
| profile | required public or mutual |
| client_ca | required for mutual, forbidden for public; PEM root bundle |
| upstream | optional literal loopback socket, different port; no remote DNS |
| max_connections | default 64; 1 to 1024 |
| max_request_bytes | default 1048576; 1 to 16777216 |
| max_response_bytes | default 4194304; 1024 to 16777216 |
| hsts_max_age_seconds | default 31536000; range 300 to 31536000 |

Example (replace placeholders; not automatic production configuration):

```toml
bind = "127.0.0.1:8443"
authority = "api.example.org"
profile = "mutual"
certificate = "/etc/https-plus/server-chain.pem"
private_key = "/etc/https-plus/server.key"
client_ca = "/etc/https-plus/client-root.pem"
upstream = "127.0.0.1:9000"
max_connections = 64
max_request_bytes = 1048576
max_response_bytes = 4194304
hsts_max_age_seconds = 300
```

A TCP-level router can expose port 443 while preserving the TLS handshake, correct SNI and Host. Do not add a plaintext fallback. For HTTP clients not negotiating HTTP/1.1, use a compatible client or choose another gateway. If you change the browser domain, plan HSTS and rollback carefully. This version does not implement max-age=0; managed rollback requires an appropriately configured HTTPS endpoint on the same domain.

## 3. Run and diagnose

```bash
./target/release/https-plus check --config /etc/https-plus/gateway.toml
./target/release/https-plus serve --config /etc/https-plus/gateway.toml
```

On Unix CTRL-C or SIGTERM stops accepting new connections and drains existing tasks for up to 30 s. Configure service supervision with a stop timeout greater than this. A sample systemd unit is included; review filesystem permissions, certificate paths, capabilities, limits and unit settings for your platform before use.

- Check loads TLS configuration and keypair but does not authenticate the public name or check live availability.
- Probe uses a CA supplied by the operator, enforces TLS 1.3, checks negotiated ALPN, HSTS/nosniff/referrer policy, status and reported version.
- The health endpoint is gateway liveness only; it stays healthy if the backend is down. Monitor backend readiness using a safe, application-defined HTTPS endpoint forwarded through the gateway, with certificate verification and client credentials where required. Alert on unexpected status or latency separately from gateway liveness.
- The gateway logs upstream response status and elapsed time, or the failure category (timeout / unavailable or invalid) and elapsed time. It does not log the request URI, body, headers, private key or client identity. Aggregate those events with external logging and alerting; no metrics server or alerting service is bundled.
- For loopback-only sustained checks, run `HTTPS_PLUS_SOAK_SECONDS=300 bash scripts/smoke-test.sh target/debug/https-plus` (up to 1,800 seconds per profile). The optional soak records per-batch p95/max latency, request count, and Linux process RSS and open descriptors. Compare staging measurements with an agreed baseline and operational budgets; the smoke is not a production capacity test.
- Status 400: invalid parsed request; 405: unsupported method/upgrade; 408: body timeout; 413: request limit; 417: unsupported Expect; 421: Host mismatched; 502: backend unavailable/invalid or response over limit; 504: backend timeout. Parser-generated errors or failed TLS may close without a service JSON body.

## 4. Rotation and updates

TLS files are read at startup. Prepare updated files and permissions, check the new config, verify the new name/chain using a staging listener, then perform a controlled restart. Monitor handshake failures, HSTS compatibility, expiry and backend readiness. No hot reload, ACME client, key vault integration or CRL/OCSP policy is provided. Plan a brief outage or availability architecture. Client CA rotation is similarly a process restart.

Upgrade dependencies in a reviewed branch; run cargo audit and full tests. Preserve previous signed/verified build and config for rollback. Never rollback to a known-vulnerable configuration simply to restore service.

## 5. Scaling limits

One request per TLS connection, no resumption and whole-body buffering are deliberate conservative tradeoffs, not performance improvements. Benchmarks must include handshake CPU, memory high-water mark, slow senders, upstream failures and realistic response sizes. Do not claim throughput or latency numbers without measurements. Tune concurrency to memory and use upstream protection for large or hostile traffic. No rate-per-IP policy is present.
