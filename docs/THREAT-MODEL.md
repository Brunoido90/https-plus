# Threat model and security boundaries

## Assets and trust

Assets: confidentiality and integrity of traffic across an untrusted network; server and client private keys; trusted CA configuration; availability of the gateway and backend; accurate request framing.

Trust boundaries:
1. Client ↔ TLS gateway: TLS 1.3 protects authenticated transport subject to PKI and implementation assumptions.
2. Gateway ↔ backend: local plaintext HTTP. The host and backend operators are trusted. A malicious local user/compromised host can bypass this boundary.
3. Build/release: source, Cargo dependency resolution, compiler, CI, artifact distribution and operating-system configuration.
4. PKI: server CA and, in mutual mode, separate client CA. The client verifier relies on the trust anchors provided by the operator.

## Risk register

| Threat | Implemented control | Remaining risk |
| --- | --- | --- |
| Network eavesdropping / tampering | rustls TLS 1.3, normal certificate validation in probe | TLS does not hide IPs, sizes or all metadata; trusted CA compromise |
| Older TLS fallback | TLS 1.3-only version configuration, no plaintext listener | External termination may have its own policy |
| 0-RTT replay | No early data or TLS 1.3 tickets | Clients can repeat normal authenticated requests; app idempotency needed |
| Unauthorized client (mutual) | Mandatory CA-validated client certificate | Lost/stolen valid key; no revocation or per-resource roles |
| Host injection/open proxy | Single authority and fixed loopback upstream | App still must validate input and external URL generation |
| Forwarded metadata spoofing | Remove known spoofable forwarding fields; set own host/proto | Other application-specific trust headers; direct access to backend |
| HTTP framing ambiguity | Hyper parser, complete bounded read, strip framing/hop fields, reserialize | Parser bugs or semantic discrepancies; independent fuzzing needed |
| Slowloris / resource exhaustion | Header/handshake/body/deadline and connection caps | Distributed attacks, CPU/memory pressure, OS backlog and local peers |
| Browser misuse | HSTS, nosniff, no-referrer | XSS, CSRF, insecure cookies, insecure first contact, policy deployment errors |
| Supply-chain compromise | Dependency audit in CI, review lockfile, read-only checkout permissions | Audit coverage incomplete; mutable dependencies/action tags and build provenance |
| Backend failure | Connect/request timeouts, generic 502/504, no retry | No high availability, circuit breaker or transactional guarantees |

## Explicit non-goals

No protection against service compromise, endpoint malware, malicious trusted CA, compromised local backend, application vulnerabilities, side-channel attacks, traffic analysis, volumetric DDoS, or all future cryptanalysis. No claim of quantum resistance, formal verification, audit certification or compliance.

## Incident response

Remove the gateway from public routing if confidentiality or integrity may be affected. Preserve relevant limited logs securely. Revoke/replace certificates and keys at their issuers; for mutual mode update trusted client CA when needed (individual certificate revocation is not implemented). Patch dependencies, rebuild from reviewed lockfile, test and restart. Notify affected parties as appropriate. Do not paste private keys, tokens, request bodies or personal data in public issue trackers.
