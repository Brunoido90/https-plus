# Verification matrix and release gate

The source was prepared in an environment without rustc, cargo or rustfmt. No successful Rust compilation, runtime test, benchmark or external audit is claimed. The development PKI script was executed with OpenSSL and the expected server/client certificate verification and untrusted-client rejection were observed. Both bash scripts were syntax-checked individually. The Python backend returned valid local JSON; TOML/YAML syntax, Python syntax, repository-relative document links and the packaged archive were checked. The repository is an **uncompiled source preview**.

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

### Before release (blocking)

- Run cargo fmt --all and commit formatted code; turn CI format check into blocking (remove continue-on-error).
- Generate, inspect and commit Cargo.lock. Change dependency resolution step to require the checked-in lock. Pin CI actions to reviewed full SHAs and document their updates.
- Run unit tests, smoke tests, clippy (target: no warnings), cargo audit and release build on GitHub; retain test logs. Run on each supported OS and document verified versions.
- Independently audit the Rust/TLS/HTTP configuration and dependency chain, including ALPN, session tickets/early data, certificate path handling, malformed framing, proxy header rules, cancellation behavior and trust boundaries.
- Negative testing for timeout, overload, duplicate headers, HTTP/1.0, request trailers, upstream failures, TLS expiry/near expiry, session tickets and graceful shutdown. Fuzz untrusted HTTP inputs in an isolated lab against reference parsers and a representative backend.
- Load-test limits, memory, socket exhaustion and latency using controlled infrastructure. Validate security headers against the actual application and browser flows.
- Establish maintainer ownership, vulnerability-reporting contact, license decision, supported versions, SBOM and signed/provenanced release process with checksums.
- Verify actual production certificates, least-privilege service and backend isolation; test staged rollout and rollback.

The live probe is intentionally narrower than conformance. It does not verify a server's full allowed version set, ticket issuance, mTLS rejection, 0-RTT handling, or internal state just by reading self-reported JSON. The workflow does not constitute security certification.
