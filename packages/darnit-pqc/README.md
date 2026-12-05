# darnit-pqc

Evidence-based post-quantum cryptography (PQC) readiness plugin for `darnit` and CycloneDX 1.6 CBOM exporter.

## Controls

- **PQ-01 Inventory**: Discovers cryptographic API usage via bundled Opengrep rules and/or an existing CBOM with stated file/language coverage (`WARN` with `incomplete_evidence` below threshold).
- **PQ-02 Quantum-vulnerable algorithms**: Evaluates discovered RSA, DSA, ECDSA, ECDH, EdDSA, X25519/X448, and classical DH call sites against a configurable transition policy (default: NIST IR 8547).
- **PQ-03 Signing chain**: Checks release workflows, Sigstore/cosign bundles, and verification policies (`WARN` with `upstream_blocked` while upstream signing/verification lacks PQC enforcement; `FAIL` when classical-only fallback is accepted).
- **PQ-04 Transport**: Assesses TLS key establishment readiness (`supported`, `enabled`, `preferred`, `enforced`) across nginx, Envoy, OpenSSL configs, Dockerfiles, and runtime/SDK versions (`N/A` when no TLS is configured).
- **PQ-05 Agility and plan**: Assesses runtime algorithm selection agility and written migration plans (`PENDING` confirmation candidate when both exist; `WARN` when only one exists).
