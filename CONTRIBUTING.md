# Contributing

1. Discuss changes and compatibility impact first; protocol changes must update the versioned profile specification.
2. Work on a branch. Keep `Cargo.lock` committed; review any dependency and lockfile changes. Never commit private keys, local CAs, sensitive captures or production config.
3. Run cargo fmt --all, cargo clippy --locked --all-targets, cargo test --locked --all-targets and the local smoke script. Add regression tests for each behavioral change.
4. Attach sanitized test evidence, including negative cases. Explain any changed TLS or HTTP defaults, resource limit and trust assumption.
5. Submit a focused pull request. A maintainer must review all security-affecting changes. A green CI run is necessary but not sufficient to release.

Dependencies should be minimized where practical; rely on established crypto/HTTP libraries rather than new parsing or cryptographic constructions. The crate forbids unsafe code in its own source, but this does not assert the same for dependencies.
