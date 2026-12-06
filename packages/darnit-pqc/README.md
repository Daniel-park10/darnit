# darnit-pqc

Post-quantum cryptography readiness plugin for [darnit](https://github.com/darnitdevorg/darnit).

This initial implementation provides:

- **PQ-01 (`CryptographicInventory`)**: Discovers first-party cryptographic API usage via bundled Opengrep/Semgrep rules (Python, Go, JavaScript/TypeScript, Java, Rust, C/C++) and/or existing CycloneDX CBOM files, recording per-asset provenance and explicit scan coverage (`languages`, `files_scanned`, `sources`, and `evidence["reason"] = "incomplete_evidence"` when below coverage threshold).
- **`export_pqc_cbom` MCP tool**: Emits standalone schema-valid CycloneDX 1.6 JSON CBOMs (`cryptographic-asset` components) or merges cryptographic assets into an existing CycloneDX BOM.
