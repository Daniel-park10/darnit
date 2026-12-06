# SPDX-License-Identifier: Apache-2.0
"""Cryptographic algorithm catalog aligned with NIST IR 8547 and CycloneDX 1.6."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Literal

QuantumCategory = Literal["vulnerable_asymmetric", "pq_or_hybrid", "symmetric_or_hash", "unknown"]

# Valid CycloneDX 1.6 ``algorithmProperties.primitive`` enum values.
CycloneDXPrimitive = Literal[
    "drbg",
    "mac",
    "block-cipher",
    "stream-cipher",
    "signature",
    "hash",
    "pke",
    "xof",
    "kdf",
    "key-agree",
    "kem",
    "ae",
    "combiner",
    "other",
    "unknown",
]


@dataclass(frozen=True)
class AlgorithmSpec:
    """Normalized specification for a discovered cryptographic algorithm."""

    canonical_name: str
    oid: str | None
    category: QuantumCategory
    primitive: CycloneDXPrimitive
    nist_quantum_security_level: int | None = None


_CATALOG: dict[str, AlgorithmSpec] = {
    # Quantum-vulnerable public-key / key-establishment / signature algorithms (NIST IR 8547)
    "rsa": AlgorithmSpec("RSA", "1.2.840.113549.1.1.1", "vulnerable_asymmetric", "pke"),
    "rsassa-pkcs1-v1_5": AlgorithmSpec(
        "RSASSA-PKCS1-v1_5", "1.2.840.113549.1.1.11", "vulnerable_asymmetric", "signature"
    ),
    "rsa-pss": AlgorithmSpec("RSA-PSS", "1.2.840.113549.1.1.10", "vulnerable_asymmetric", "signature"),
    "rsa-oaep": AlgorithmSpec("RSA-OAEP", "1.2.840.113549.1.1.7", "vulnerable_asymmetric", "pke"),
    "dsa": AlgorithmSpec("DSA", "1.2.840.10040.4.1", "vulnerable_asymmetric", "signature"),
    "ecdsa": AlgorithmSpec("ECDSA", "1.2.840.10045.4", "vulnerable_asymmetric", "signature"),
    "ecdh": AlgorithmSpec("ECDH", "1.3.132.1.12", "vulnerable_asymmetric", "key-agree"),
    "ecdhe": AlgorithmSpec("ECDHE", "1.3.132.1.12", "vulnerable_asymmetric", "key-agree"),
    "eddsa": AlgorithmSpec("EdDSA", "1.3.101.112", "vulnerable_asymmetric", "signature"),
    "ed25519": AlgorithmSpec("Ed25519", "1.3.101.112", "vulnerable_asymmetric", "signature"),
    "ed448": AlgorithmSpec("Ed448", "1.3.101.113", "vulnerable_asymmetric", "signature"),
    "x25519": AlgorithmSpec("X25519", "1.3.101.110", "vulnerable_asymmetric", "key-agree"),
    "x448": AlgorithmSpec("X448", "1.3.101.111", "vulnerable_asymmetric", "key-agree"),
    "dh": AlgorithmSpec("DH", "1.2.840.113549.1.3.1", "vulnerable_asymmetric", "key-agree"),
    "diffie-hellman": AlgorithmSpec("DH", "1.2.840.113549.1.3.1", "vulnerable_asymmetric", "key-agree"),
    # Standardized NIST post-quantum & hybrid algorithms / KEMs (FIPS 203, 204, 205)
    "ml-kem": AlgorithmSpec("ML-KEM", "2.16.840.1.101.3.4.4", "pq_or_hybrid", "kem", 1),
    "ml-kem-512": AlgorithmSpec("ML-KEM-512", "2.16.840.1.101.3.4.4.1", "pq_or_hybrid", "kem", 1),
    "ml-kem-768": AlgorithmSpec("ML-KEM-768", "2.16.840.1.101.3.4.4.2", "pq_or_hybrid", "kem", 3),
    "ml-kem-1024": AlgorithmSpec("ML-KEM-1024", "2.16.840.1.101.3.4.4.3", "pq_or_hybrid", "kem", 5),
    "mlkem768": AlgorithmSpec("ML-KEM-768", "2.16.840.1.101.3.4.4.2", "pq_or_hybrid", "kem", 3),
    "mlkem1024": AlgorithmSpec("ML-KEM-1024", "2.16.840.1.101.3.4.4.3", "pq_or_hybrid", "kem", 5),
    "x25519mlkem768": AlgorithmSpec("X25519MLKEM768", None, "pq_or_hybrid", "kem", 3),
    "mlkem768x25519": AlgorithmSpec("MLKEM768-X25519", None, "pq_or_hybrid", "kem", 3),
    "mlkem768-x25519": AlgorithmSpec("MLKEM768-X25519", None, "pq_or_hybrid", "kem", 3),
    "secp256r1mlkem768": AlgorithmSpec("SecP256r1MLKEM768", None, "pq_or_hybrid", "kem", 3),
    "secp384r1mlkem1024": AlgorithmSpec("SecP384r1MLKEM1024", None, "pq_or_hybrid", "kem", 5),
    "ml-dsa": AlgorithmSpec("ML-DSA", "2.16.840.1.101.3.4.3", "pq_or_hybrid", "signature", 2),
    "ml-dsa-44": AlgorithmSpec("ML-DSA-44", "2.16.840.1.101.3.4.3.17", "pq_or_hybrid", "signature", 2),
    "ml-dsa-65": AlgorithmSpec("ML-DSA-65", "2.16.840.1.101.3.4.3.18", "pq_or_hybrid", "signature", 3),
    "ml-dsa-87": AlgorithmSpec("ML-DSA-87", "2.16.840.1.101.3.4.3.19", "pq_or_hybrid", "signature", 5),
    "slh-dsa": AlgorithmSpec("SLH-DSA", "2.16.840.1.101.3.4.3.20", "pq_or_hybrid", "signature", 1),
    # Non-vulnerable symmetric / hash / MAC / KDF primitives
    "aes": AlgorithmSpec("AES", "2.16.840.1.101.3.4.1", "symmetric_or_hash", "block-cipher"),
    "aes-256-gcm": AlgorithmSpec("AES-256-GCM", "2.16.840.1.101.3.4.1.46", "symmetric_or_hash", "ae"),
    "chacha20-poly1305": AlgorithmSpec("ChaCha20-Poly1305", None, "symmetric_or_hash", "ae"),
    "sha-256": AlgorithmSpec("SHA-256", "2.16.840.1.101.3.4.2.1", "symmetric_or_hash", "hash"),
    "sha-384": AlgorithmSpec("SHA-384", "2.16.840.1.101.3.4.2.2", "symmetric_or_hash", "hash"),
    "sha-512": AlgorithmSpec("SHA-512", "2.16.840.1.101.3.4.2.3", "symmetric_or_hash", "hash"),
    "sha3-256": AlgorithmSpec("SHA3-256", "2.16.840.1.101.3.4.2.8", "symmetric_or_hash", "hash"),
    "hmac-sha256": AlgorithmSpec("HMAC-SHA256", "1.2.840.113549.2.9", "symmetric_or_hash", "mac"),
    "hkdf": AlgorithmSpec("HKDF", None, "symmetric_or_hash", "kdf"),
    "pbkdf2": AlgorithmSpec("PBKDF2", "1.2.840.113549.1.5.12", "symmetric_or_hash", "kdf"),
}

_SUBSTRING_HINTS: tuple[tuple[str, str], ...] = (
    ("x25519mlkem768", "x25519mlkem768"),
    ("mlkem768x25519", "mlkem768x25519"),
    ("mlkem768-x25519", "mlkem768x25519"),
    ("secp256r1mlkem768", "secp256r1mlkem768"),
    ("secp384r1mlkem1024", "secp384r1mlkem1024"),
    ("ml-kem-1024", "ml-kem-1024"),
    ("ml-kem-768", "ml-kem-768"),
    ("ml-kem-512", "ml-kem-512"),
    ("mlkem1024", "mlkem1024"),
    ("mlkem768", "mlkem768"),
    ("ml-kem", "ml-kem"),
    ("mlkem", "ml-kem"),
    ("ml-dsa-87", "ml-dsa-87"),
    ("ml-dsa-65", "ml-dsa-65"),
    ("ml-dsa-44", "ml-dsa-44"),
    ("ml-dsa", "ml-dsa"),
    ("mldsa", "ml-dsa"),
    ("slh-dsa", "slh-dsa"),
    ("slhdsa", "slh-dsa"),
    ("ed25519", "ed25519"),
    ("ed448", "ed448"),
    ("eddsa", "eddsa"),
    ("x25519", "x25519"),
    ("x448", "x448"),
    ("ecdsa", "ecdsa"),
    ("ecdhe", "ecdhe"),
    ("ecdh", "ecdh"),
    ("rsa-oaep", "rsa-oaep"),
    ("rsa-pss", "rsa-pss"),
    ("rsa", "rsa"),
    ("dsa", "dsa"),
    ("diffie", "dh"),
)

VALID_CYCLONEDX_PRIMITIVES: frozenset[str] = frozenset(
    {
        "drbg",
        "mac",
        "block-cipher",
        "stream-cipher",
        "signature",
        "hash",
        "pke",
        "xof",
        "kdf",
        "key-agree",
        "kem",
        "ae",
        "combiner",
        "other",
        "unknown",
    }
)


def normalize_algorithm(raw: str) -> AlgorithmSpec:
    """Resolve an algorithm string to its normalized :class:`AlgorithmSpec`."""
    cleaned = raw.strip().lower()
    if cleaned in _CATALOG:
        return _CATALOG[cleaned]
    compact = cleaned.replace("_", "-")
    if compact in _CATALOG:
        return _CATALOG[compact]
    for needle, key in _SUBSTRING_HINTS:
        if needle in compact:
            return _CATALOG[key]
    return AlgorithmSpec(raw.strip() or "unknown", None, "unknown", "unknown")


def coerce_cyclonedx_primitive(raw: str | None) -> CycloneDXPrimitive:
    """Coerce an arbitrary role/primitive string to a valid CycloneDX 1.6 enum value."""
    if not raw:
        return "unknown"
    lowered = raw.strip().lower()
    if lowered in VALID_CYCLONEDX_PRIMITIVES:
        return lowered  # type: ignore[return-value]
    if lowered in ("public-key", "public_key", "asymmetric"):
        return "pke"
    if lowered in ("key-establishment", "key_establishment", "key-agreement"):
        return "key-agree"
    if lowered in ("hybrid-kem", "hybrid_kem"):
        return "kem"
    if lowered in ("symmetric", "cipher"):
        return "block-cipher"
    return "other"


__all__ = [
    "AlgorithmSpec",
    "CycloneDXPrimitive",
    "QuantumCategory",
    "VALID_CYCLONEDX_PRIMITIVES",
    "coerce_cyclonedx_primitive",
    "normalize_algorithm",
]
