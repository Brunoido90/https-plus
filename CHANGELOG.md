# Changelog

## Unreleased

- Commit the dependency lockfile based on the resolved CI dependencies and require locked builds and tests on all CI platforms.
- Replace `rustls-pemfile` with `rustls-pki-types` PEM loading; keep TLS policy unchanged.
- Add local smoke coverage for valid certificate bundles and invalid credential files.

## 0.1.0 — source preview (2026-12-28)

- Strict TLS 1.3 public and mutual certificate profiles.
- Native Rust HTTP/1.1 listener, bounded request/response gateway and fixed-loopback forwarding.
- Security headers, policy/liveness endpoints, config check and verified probe.
- Development PKI, sample backend/configuration, unit and smoke test sources, CI and audit workflow.
- German handbook, English specification, threat model and operator guide.

No prebuilt executable, Rust build result, conformance certificate or performance results are included.
