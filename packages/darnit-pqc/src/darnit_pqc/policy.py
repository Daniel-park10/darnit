"""Configurable post-quantum transition policy definitions (default: NIST IR 8547)."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import date
from typing import Literal

QuantumCategory = Literal["vulnerable_asymmetric", "pq_or_hybrid", "symmetric_or_hash", "unknown"]
AlgorithmVerdict = Literal["pass", "warn", "fail", "unknown"]

DEFAULT_POLICY_NAME = "nist-ir-8547"
NIST_DEPRECATED_AFTER = date(2030, 12, 31)
NIST_DISALLOWED_AFTER = date(2035, 12, 31)

# Canonical lowercase keys -> (display name, OID if standardized, category, role).
_ALGORITHM_CATALOG: dict[str, tuple[str, str | None, QuantumCategory, str]] = {
    # Quantum-vulnerable public-key / key-establishment algorithms
    "rsa": ("RSA", "1.2.840.113549.1.1.1", "vulnerable_asymmetric", "public-key"),
    "rsassa-pkcs1-v1_5": ("RSASSA-PKCS1-v1_5", "1.2.840.113549.1.1.11", "vulnerable_asymmetric", "signature"),
    "rsa-pss": ("RSA-PSS", "1.2.840.113549.1.1.10", "vulnerable_asymmetric", "signature"),
    "rsa-oaep": ("RSA-OAEP", "1.2.840.113549.1.1.7", "vulnerable_asymmetric", "key-establishment"),
    "dsa": ("DSA", "1.2.840.10040.4.1", "vulnerable_asymmetric", "signature"),
    "ecdsa": ("ECDSA", "1.2.840.10045.4", "vulnerable_asymmetric", "signature"),
    "ecdh": ("ECDH", "1.3.132.1.12", "vulnerable_asymmetric", "key-establishment"),
    "ecdhe": ("ECDHE", "1.3.132.1.12", "vulnerable_asymmetric", "key-establishment"),
    "eddsa": ("EdDSA", "1.3.101.112", "vulnerable_asymmetric", "signature"),
    "ed25519": ("Ed25519", "1.3.101.112", "vulnerable_asymmetric", "signature"),
    "ed448": ("Ed448", "1.3.101.113", "vulnerable_asymmetric", "signature"),
    "x25519": ("X25519", "1.3.101.110", "vulnerable_asymmetric", "key-establishment"),
    "x448": ("X448", "1.3.101.111", "vulnerable_asymmetric", "key-establishment"),
    "dh": ("DH", "1.2.840.113549.1.3.1", "vulnerable_asymmetric", "key-establishment"),
    "diffie-hellman": ("DH", "1.2.840.113549.1.3.1", "vulnerable_asymmetric", "key-establishment"),
    # Standardized NIST post-quantum & hybrid algorithms / KEMs
    "ml-kem": ("ML-KEM", "2.16.840.1.101.3.4.4", "pq_or_hybrid", "kem"),
    "ml-kem-512": ("ML-KEM-512", "2.16.840.1.101.3.4.4.1", "pq_or_hybrid", "kem"),
    "ml-kem-768": ("ML-KEM-768", "2.16.840.1.101.3.4.4.2", "pq_or_hybrid", "kem"),
    "ml-kem-1024": ("ML-KEM-1024", "2.16.840.1.101.3.4.4.3", "pq_or_hybrid", "kem"),
    "mlkem768": ("ML-KEM-768", "2.16.840.1.101.3.4.4.2", "pq_or_hybrid", "kem"),
    "mlkem1024": ("ML-KEM-1024", "2.16.840.1.101.3.4.4.3", "pq_or_hybrid", "kem"),
    "x25519mlkem768": ("X25519MLKEM768", None, "pq_or_hybrid", "hybrid-kem"),
    "secp256r1mlkem768": ("SecP256r1MLKEM768", None, "pq_or_hybrid", "hybrid-kem"),
    "secp384r1mlkem1024": ("SecP384r1MLKEM1024", None, "pq_or_hybrid", "hybrid-kem"),
    "ml-dsa": ("ML-DSA", "2.16.840.1.101.3.4.3", "pq_or_hybrid", "signature"),
    "ml-dsa-44": ("ML-DSA-44", "2.16.840.1.101.3.4.3.17", "pq_or_hybrid", "signature"),
    "ml-dsa-65": ("ML-DSA-65", "2.16.840.1.101.3.4.3.18", "pq_or_hybrid", "signature"),
    "ml-dsa-87": ("ML-DSA-87", "2.16.840.1.101.3.4.3.19", "pq_or_hybrid", "signature"),
    "slh-dsa": ("SLH-DSA", "2.16.840.1.101.3.4.3.20", "pq_or_hybrid", "signature"),
    # Non-vulnerable symmetric / hash primitives (not broken by Shor's algorithm)
    "aes": ("AES", "2.16.840.1.101.3.4.1", "symmetric_or_hash", "symmetric"),
    "aes-256-gcm": ("AES-256-GCM", "2.16.840.1.101.3.4.1.46", "symmetric_or_hash", "symmetric"),
    "chacha20-poly1305": ("ChaCha20-Poly1305", None, "symmetric_or_hash", "symmetric"),
    "sha-256": ("SHA-256", "2.16.840.1.101.3.4.2.1", "symmetric_or_hash", "hash"),
    "sha-384": ("SHA-384", "2.16.840.1.101.3.4.2.2", "symmetric_or_hash", "hash"),
    "sha-512": ("SHA-512", "2.16.840.1.101.3.4.2.3", "symmetric_or_hash", "hash"),
    "sha3-256": ("SHA3-256", "2.16.840.1.101.3.4.2.8", "symmetric_or_hash", "hash"),
}

_SUBSTRING_HINTS: tuple[tuple[str, str], ...] = (
    ("x25519mlkem768", "x25519mlkem768"),
    ("secp256r1mlkem768", "secp256r1mlkem768"),
    ("secp384r1mlkem1024", "secp384r1mlkem1024"),
    ("ml-kem-1024", "ml-kem-1024"),
    ("ml-kem-768", "ml-kem-768"),
    ("ml-kem-512", "ml-kem-512"),
    ("ml-kem", "ml-kem"),
    ("mlkem", "ml-kem"),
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
    ("rsa", "rsa"),
    ("dsa", "dsa"),
    ("diffie", "dh"),
)


@dataclass(frozen=True)
class TransitionPolicy:
    """Resolved cryptographic transition policy for evaluating findings."""

    name: str = DEFAULT_POLICY_NAME
    target_date: date = NIST_DEPRECATED_AFTER
    assessment_date: date = date.today()
    deprecated_after: date = NIST_DEPRECATED_AFTER
    disallowed_after: date = NIST_DISALLOWED_AFTER
    allow_hybrid: bool = True

    @classmethod
    def from_config(cls, config: dict[str, object] | None = None) -> TransitionPolicy:
        """Build a :class:`TransitionPolicy` from step config overrides."""
        cfg = config or {}
        name = str(cfg.get("policy") or DEFAULT_POLICY_NAME)
        deprecated_after = _parse_date(cfg.get("deprecated_after"), NIST_DEPRECATED_AFTER)
        disallowed_after = _parse_date(cfg.get("disallowed_after"), NIST_DISALLOWED_AFTER)
        target_date = _parse_date(cfg.get("target_date"), deprecated_after)
        assessment_date = _parse_date(cfg.get("assessment_date"), date.today())
        allow_hybrid = bool(cfg.get("allow_hybrid", True))
        return cls(
            name=name,
            target_date=target_date,
            assessment_date=assessment_date,
            deprecated_after=deprecated_after,
            disallowed_after=disallowed_after,
            allow_hybrid=allow_hybrid,
        )


def _parse_date(value: object, default: date) -> date:
    if value is None:
        return default
    if isinstance(value, date):
        return value
    text = str(value).strip()
    if not text:
        return default
    if len(text) == 4 and text.isdigit():
        return date(int(text), 12, 31)
    return date.fromisoformat(text)


def normalize_algorithm(raw: str) -> tuple[str, str | None, QuantumCategory, str]:
    """Normalize an algorithm identifier to ``(canonical_name, oid, category, role)``."""
    cleaned = raw.strip().lower()
    if cleaned in _ALGORITHM_CATALOG:
        return _ALGORITHM_CATALOG[cleaned]
    compact = cleaned.replace("_", "-")
    if compact in _ALGORITHM_CATALOG:
        return _ALGORITHM_CATALOG[compact]
    for needle, key in _SUBSTRING_HINTS:
        if needle in compact:
            return _ALGORITHM_CATALOG[key]
    return raw.strip(), None, "unknown", "unknown"


def evaluate_algorithm(
    algorithm: str,
    policy: TransitionPolicy,
    *,
    has_hybrid_or_pq_path: bool = False,
) -> tuple[AlgorithmVerdict, str]:
    """Judge one algorithm asset against ``policy``.

    Returns ``(verdict, rationale)``. Vulnerable asymmetric algorithms yield
    ``"pass"`` when a PQ/hybrid migration path is active, ``"warn"`` while
    ``policy.assessment_date <= policy.target_date``, and ``"fail"`` after
    ``policy.target_date`` (matching NIST IR 8547 cutoff transitions).
    """
    canonical, _, category, role = normalize_algorithm(algorithm)
    if category == "pq_or_hybrid":
        return "pass", f"{canonical} ({role}) satisfies {policy.name}"
    if category == "symmetric_or_hash":
        return "pass", f"{canonical} ({role}) is symmetric/hash and not broken by Shor's algorithm"
    if category == "vulnerable_asymmetric":
        if has_hybrid_or_pq_path and policy.allow_hybrid:
            return "pass", f"{canonical} has a configured PQ or hybrid transition path"
        if policy.assessment_date > policy.target_date:
            milestone = (
                f"disallowed after {policy.disallowed_after.isoformat()}"
                if policy.assessment_date > policy.disallowed_after
                else f"past target transition date {policy.target_date.isoformat()}"
            )
            return "fail", f"{canonical} ({role}) is quantum-vulnerable ({milestone})"
        return (
            "warn",
            f"{canonical} ({role}) is quantum-vulnerable under {policy.name} "
            f"(deprecated after {policy.deprecated_after.isoformat()}, "
            f"target {policy.target_date.isoformat()})",
        )
    return "unknown", f"Unclassified cryptographic algorithm '{canonical}'"
