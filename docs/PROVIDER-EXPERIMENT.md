# Experimental TLS provider candidate — do not merge as-is

This branch is an isolated feasibility test for issue #5 based on PR #4 head `8d2f30319a9eddad5cbab3abbb29248ac5d6a6dc`. The ring baseline and main are unchanged.

The candidate selects rustls's AWS-LC provider explicitly in server and verified probe. TLS 1.3-only, certificate verification, client-auth profiles, disabled early data/tickets, and HTTP behavior are unchanged. The verified probe reports the negotiated key exchange group from the local TLS connection. The local tests require X25519MLKEM768 for two AWS-LC peers and explicitly test classical X25519-only clients for interoperability. Hybrid key establishment alone is not post-quantum authentication or an assurance about every connection.

The temporary Linux workflow resolves a candidate lock once from the baseline, captures the exact lock and tree, then uses locked builds and tests. Review the candidate dependency diff and supply chain before accepting the lock. If successful, commit the reviewed lock, restore normal locked CI, rerun on Linux x86-64, ARM64 and Windows, update the profile documentation, and perform independent security review and staging tests. This is not a release or a production configuration.
