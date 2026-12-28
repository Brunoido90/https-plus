# Security policy

## Supported versions

0.1.x is an experimental, unsupported source preview. No production support window or SLA is promised.

## Reporting

Do not post exploit details, private keys, certificates with private keys, tokens, customer data or sensitive logs in a public issue. Once a maintainer has established ownership, enable GitHub private vulnerability reporting (Security → Advisories) and publish a maintained security contact. Until then, this archive has no official security reporting service. Report suspected defects privately to the repository owner.

A report should include the version/commit, deployment profile, relevant sanitized config, environment, impact and minimal reproduction against a local test service. Coordinate disclosure with the maintainer.

## Scope

See [threat model](docs/THREAT-MODEL.md) and [release gate](docs/VALIDATION.md). HTTPS Plus is not a new cryptographic scheme and must not be advertised as unbreakable, audited or production-ready.
