# Verification matrix and release gate

## Recorded evidence

[CI run 16](https://github.com/Brunoido90/https-plus/actions/runs/52844514487) on Linux x86-64 passed all seven Rust tests and the local gateway checks. The clients were curl, the Rust probe and Python 3.14.4 with OpenSSL 3.5.5. Checks included TLS 1.2 rejection, certificate trust, hostname validation, required client credentials, Host policy, header handling and message limits.

### Short loopback load test

Each profile completed 360 requests at 1, 4, 8, 4 and 1 concurrent clients, followed by one successful recovery request. Each request opened a fresh verified connection. The public workload mixed policy reads and backend POSTs. Mutual TLS used policy reads only. The table shows the 160 requests per profile at eight clients in [the job log](https://github.com/Brunoido90/https-plus/actions/runs/52844514487/job/163586276389).

| Profile | Requests/s | Median | 95th percentile | Maximum |
| --- | ---: | ---: | ---: | ---: |
| Public | 447.2 | 17.24 ms | 24.53 ms | 32.47 ms |
| Mutual TLS | 386.6 | 19.78 ms | 27.86 ms | 33.24 ms |

Timing includes the client, connection setup and response processing on a shared runner. The workloads differ. These figures cannot isolate mTLS overhead or predict production throughput. The test stays below the configured 16-connection limit. It does not measure saturation or long-term resource growth.

### Platform coverage

[Run 17](https://github.com/Brunoido90/https-plus/actions/runs/52844840337) added two passing jobs. [Ubuntu ARM64](https://github.com/Brunoido90/https-plus/actions/runs/52844840337/job/163587368963) built the gateway and completed five fresh start/load/stop cycles with temporary certificates (3,600 load requests and ten recovery checks). [Windows x86-64](https://github.com/Brunoido90/https-plus/actions/runs/52844840337/job/163587369453) built the executable and passed seven Rust tests. Windows network behavior and browser compatibility remain unverified.

### Release evidence still needed

- The dependency scan covered 99 resolved crates and flagged unmaintained `rustls-pemfile` ([RUSTSEC-2025-0134](https://rustsec.org/advisories/RUSTSEC-2025-0134)). Certificate and key loading now use `rustls-pki-types`; the old crate is removed from the committed lockfile. Re-run the certificate and dependency checks against the new revision before closing this finding. A passing audit step can include maintenance warnings.

- [Run 25](https://github.com/Brunoido90/https-plus/actions/runs/53044551727) passed Linux x86-64, ARM64 and Windows builds/tests, both local TLS profiles, the dependency vulnerability audit (98 crates) and release build on the PEM migration revision. The two deprecation warnings originate from `rustls::crypto::ring::default_provider` in the server and probe: the reported reason is no post-quantum algorithm support. Do not hide the warnings or treat the existing provider as quantum-resistant. A provider change requires a separate reviewed compatibility/security decision, locked dependency review, TLS policy/negotiation checks and all platform tests. Cargo-audit installation also warned about yanked dependencies in its own lockfile; review the audit tool supply chain separately.
- The short CI soak now runs for 60 seconds per profile on Linux x86-64, with batch timings, request counts, process RSS and descriptor observations. Backend stop/restart smoke verifies that gateway liveness remains separate and forwarding recovers. Evidence for these new checks is pending on the new revision; it cannot replace sustained staging.
- For a sustained staging run, record the exact revision, dependency lock, platform, backend, test duration, latency distribution, error counts, memory and open descriptors over time. Compare the same workload against an agreed HTTPS baseline and verify recovery after load stops.
- Have an independent reviewer reproduce the checks and record findings, fixes and retest results against a specific revision. Keep production rollout blocked until the remaining gates below are satisfied.

## Test matrix

| ID | Test | Expected result | Mechanism |
| --- | --- | --- | --- |
| C01 | public with client_ca | reject config | smoke |
| C02 | invalid authority or URI | reject | Rust unit tests |
| T01 | valid server name/CA, TLS 1.3 | authenticated connection | probe/smoke |
| T02 | TLS 1.2-only client | fail handshake | smoke curl |
| T03 | wrong CA or server name | fail validation | smoke |
| T04 | mutual client certificate from expected CA | HTTP 200 | smoke |
| T05 | no or wrong client certificate | fail | smoke |
| T06 | valid certificate bundle | accepted | smoke |
| T07 | empty, malformed, missing or mismatched PEM credentials; empty mutual CA | reject configuration | smoke |
| H01 | policy/health | 200 and security headers | smoke |
| H02 | foreign Host | 421 | smoke |
| H03 | TRACE or unsupported local method | 405 | smoke |
| H04 | 2 KiB body vs 1 KiB limit | 413 | smoke |
| H05 | injected forwarding and nominated hop headers | removed; known values regenerated | unit/smoke |
| H06 | oversized upstream response | 502 | smoke |
| H07 | invalid Connection tokens | rejected | unit |
| P01 | upstream method, path/query and body | forwarded | smoke |
| A01 | configured TLS 1.3 early-data/ticket policy | code review; additional live negative test required | source |
| A02 | deadline/concurrency under adversarial load | bounded resources; measure in lab | manual release gate |
| A03 | request parsing, chunked bodies, trailers, framing, HEAD/304 | fuzz/property & integration coverage still needed | manual release gate |
| L01 | staged loopback load and recovery | correct data and policy at each stage | smoke |
| L02 | bounded repeated connections / short soak | correct responses, resource observations and recovery | smoke (Linux CI) |
| P02 | backend stopped then restarted | gateway health 200; forwarding 502 while stopped; forwarding 200 after restart | smoke |

### Before release (blocking)

- Confirm the blocking cargo fmt --all -- --check step passes on the exact release candidate.
- Keep the committed Cargo.lock reviewed and require it for builds and tests. CI action references are pinned to the exact SHAs observed in run 25; independently review their provenance and update the deprecated Node.js 20 actions before release.
- Run unit tests, smoke tests, clippy (target: no warnings), cargo audit and release build on GitHub; retain test logs. Run on each supported OS and document verified versions.
- Independently audit the Rust/TLS/HTTP configuration and dependency chain, including ALPN, session tickets/early data, certificate path handling, malformed framing, proxy header rules, cancellation behavior and trust boundaries.
- Negative testing for timeout, overload, duplicate headers, HTTP/1.0, request trailers, upstream failures, TLS expiry/near expiry, session tickets and graceful shutdown. Fuzz untrusted HTTP inputs in an isolated lab against reference parsers and a representative backend.
- Load-test limits, memory, socket exhaustion and latency using controlled infrastructure. Validate security headers against the actual application and browser flows.
- Establish maintainer ownership, vulnerability-reporting contact, license decision, supported versions, SBOM and signed/provenanced release process with checksums.
- Verify actual production certificates, least-privilege service and backend isolation; test staged rollout and rollback.

The live probe is intentionally narrower than conformance. It does not verify a server's full allowed version set, ticket issuance, mTLS rejection, 0-RTT handling, or internal state just by reading self-reported JSON. The workflow does not constitute security certification.
