"""PQ-04 TLS transport post-quantum key-establishment assessment."""

from __future__ import annotations

import os
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

from darnit.core.repo_files import read_repository_text, within_repository

TransportLevel = Literal["none", "classical_only", "supported", "enabled", "preferred", "enforced"]

_LEVEL_RANK: dict[TransportLevel, int] = {
    "none": 0,
    "classical_only": 1,
    "supported": 2,
    "enabled": 3,
    "preferred": 4,
    "enforced": 5,
}

# Standardized PQ / hybrid KEM identifiers recognized across nginx, Envoy, OpenSSL, Go.
_STANDARD_PQ_KEMS = frozenset(
    {
        "x25519mlkem768",
        "secp256r1mlkem768",
        "secp384r1mlkem1024",
        "mlkem768",
        "mlkem1024",
        "ml-kem-768",
        "ml-kem-1024",
        "ml-kem-512",
        "tls.x25519mlkem768",
    }
)
_DRAFT_ONLY_KEMS = frozenset({"x25519kyber768draft00", "kyber768"})

_SKIP_DIRS = frozenset({".git", "node_modules", ".venv", "venv", "dist", "build", "__pycache__", "vendor"})

_TLS_FILENAMES = frozenset(
    {
        "nginx.conf",
        "envoy.yaml",
        "envoy.yml",
        "openssl.cnf",
        "openssl.conf",
        "haproxy.cfg",
        "Caddyfile",
        "go.mod",
        "Dockerfile",
        "Containerfile",
    }
)


@dataclass(frozen=True)
class TransportEvidence:
    """Normalized TLS / key-establishment assessment result."""

    level: TransportLevel
    tls_configured: bool
    checked_files: tuple[str, ...]
    signals: tuple[dict[str, Any], ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "level": self.level,
            "tls_configured": self.tls_configured,
            "checked_files": list(self.checked_files),
            "signals": list(self.signals),
        }


def level_meets_minimum(level: TransportLevel, min_level: str) -> bool:
    """Return True if ``level`` is at or above ``min_level``."""
    target: TransportLevel = min_level if min_level in _LEVEL_RANK else "enabled"  # type: ignore[assignment]
    return _LEVEL_RANK[level] >= _LEVEL_RANK[target]


def _classify_kem_tokens(tokens: list[str]) -> TransportLevel:
    cleaned = [t.strip().strip("'\"").lower() for t in tokens if t.strip()]
    if not cleaned:
        return "classical_only"
    pq_positions = [idx for idx, t in enumerate(cleaned) if t in _STANDARD_PQ_KEMS or "mlkem" in t or "ml-kem" in t]
    if not pq_positions:
        if any(d in t for t in cleaned for d in _DRAFT_ONLY_KEMS):
            return "supported"
        return "classical_only"
    if len(pq_positions) == len(cleaned):
        return "enforced"
    if pq_positions[0] == 0:
        return "preferred"
    return "enabled"


def _inspect_text_config(rel: str, text: str) -> tuple[bool, TransportLevel, dict[str, Any] | None]:
    lower = text.lower()
    # nginx: ssl_ecdh_curve X25519MLKEM768:X25519; or ssl_conf_command Curves ...
    m = re.search(r"(?im)^\s*(?:ssl_ecdh_curve|ssl_conf_command\s+curves)\s+([^;\n#]+)", text)
    if m:
        tokens = re.split(r"[:,\s]+", m.group(1).strip())
        lvl = _classify_kem_tokens(tokens)
        return True, lvl, {"file": rel, "kind": "nginx_or_openssl_curves", "curves": tokens, "level": lvl}

    # OpenSSL config: Groups = X25519MLKEM768:X25519
    m = re.search(r"(?im)^\s*(?:groups|curves)\s*=\s*([^\n#]+)", text)
    if m and ("ssl" in lower or "openssl" in rel.lower() or "system_default" in lower):
        tokens = re.split(r"[:,\s]+", m.group(1).strip())
        lvl = _classify_kem_tokens(tokens)
        return True, lvl, {"file": rel, "kind": "openssl_groups", "groups": tokens, "level": lvl}

    # Envoy YAML ecdh_curves:
    if "common_tls_context" in lower or "tls_params" in lower or "envoy" in rel.lower():
        if "ecdh_curves" in lower:
            block = re.search(r"ecdh_curves\s*:\s*\[([^\]]+)\]", text, re.IGNORECASE)
            if block:
                tokens = re.split(r"[,\s]+", block.group(1))
            else:
                lines = re.findall(r"ecdh_curves\s*:\s*\n((?:\s*-\s*[^\n]+\n?)+)", text, re.IGNORECASE)
                tokens = re.findall(r"-\s*([^\n#]+)", lines[0]) if lines else []
            lvl = _classify_kem_tokens(tokens)
            return True, lvl, {"file": rel, "kind": "envoy_tls", "curves": [t.strip() for t in tokens], "level": lvl}
        if "common_tls_context" in lower:
            return True, "classical_only", {"file": rel, "kind": "envoy_tls", "level": "classical_only"}

    # Generic TLS config detection (nginx listen ssl, Apache SSLEngine, Caddy tls, ssl_certificate)
    if re.search(r"(?im)^\s*(ssl_certificate\b|ssl_protocols\b|listen\s+\d+\s+ssl\b|SSLEngine\s+on\b)", text):
        return True, "classical_only", {"file": rel, "kind": "tls_listener", "level": "classical_only"}

    return False, "none", None


def _parse_go_minor(go_mod_text: str) -> tuple[int, int] | None:
    m = re.search(r"(?m)^\s*go\s+(\d+)\.(\d+)", go_mod_text)
    if not m:
        return None
    return int(m.group(1)), int(m.group(2))


def assess_transport(repo_root: Path) -> TransportEvidence:
    """Assess configured TLS transport post-quantum key-establishment readiness."""
    root = Path(repo_root).resolve()
    checked: list[str] = []
    signals: list[dict[str, Any]] = []
    tls_configured = False
    best_level: TransportLevel = "none"
    explicit_classical_override = False

    go_version: tuple[int, int] | None = None
    go_tls_used = False
    go_curve_override: list[str] | None = None
    openssl_version_default = False

    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in _SKIP_DIRS)
        for fname in sorted(filenames):
            fpath = Path(dirpath) / fname
            if not within_repository(root, fpath):
                continue
            rel = fpath.relative_to(root).as_posix()
            suffix = fpath.suffix.lower()
            is_candidate = (
                fname in _TLS_FILENAMES
                or fname.startswith(("Dockerfile", "Containerfile", "nginx", "envoy", "openssl"))
                or suffix in (".conf", ".cnf", ".yaml", ".yml", ".go")
            )
            if not is_candidate:
                continue
            try:
                text = read_repository_text(root, fpath)
            except (OSError, UnicodeDecodeError):
                continue
            checked.append(rel)

            if fname == "go.mod":
                go_version = _parse_go_minor(text)
                continue

            if suffix == ".go":
                if "crypto/tls" in text or "ListenAndServeTLS" in text or "tls.Config" in text:
                    go_tls_used = True
                    m = re.search(r"CurvePreferences\s*:\s*\[\]tls\.CurveID\{([^}]+)\}", text)
                    if m:
                        curves = [c.strip() for c in m.group(1).split(",") if c.strip()]
                        go_curve_override = curves
                        lvl = _classify_kem_tokens(curves)
                        signals.append({"file": rel, "kind": "go_tls_config", "curves": curves, "level": lvl})
                        tls_configured = True
                        if lvl == "classical_only":
                            explicit_classical_override = True
                        elif _LEVEL_RANK[lvl] > _LEVEL_RANK[best_level]:
                            best_level = lvl
                continue

            if fname.startswith(("Dockerfile", "Containerfile")):
                if m_ssl := re.search(r"openssl(?:=|\s+v?)?(\d+)\.(\d+)", text, re.IGNORECASE):
                    ver = (int(m_ssl.group(1)), int(m_ssl.group(2)))
                    if ver >= (3, 5):
                        openssl_version_default = True
                        signals.append({"file": rel, "kind": "openssl_runtime", "version": f"{ver[0]}.{ver[1]}", "level": "enabled"})
                if m_go := re.search(r"FROM\s+golang:(\d+)\.(\d+)", text, re.IGNORECASE):
                    ver = (int(m_go.group(1)), int(m_go.group(2)))
                    if go_version is None or ver > go_version:
                        go_version = ver
                continue

            has_tls, lvl, sig = _inspect_text_config(rel, text)
            if has_tls:
                tls_configured = True
                if sig:
                    signals.append(sig)
                if _LEVEL_RANK[lvl] > _LEVEL_RANK[best_level]:
                    best_level = lvl

    if go_tls_used:
        tls_configured = True
        if go_version and go_version >= (1, 24) and go_curve_override is None:
            signals.append({"file": "go.mod", "kind": "go_default_mlkem", "go_version": f"{go_version[0]}.{go_version[1]}", "level": "enabled"})
            if _LEVEL_RANK["enabled"] > _LEVEL_RANK[best_level]:
                best_level = "enabled"
        elif explicit_classical_override:
            if _LEVEL_RANK["classical_only"] > _LEVEL_RANK[best_level]:
                best_level = "classical_only"
        elif _LEVEL_RANK["classical_only"] > _LEVEL_RANK[best_level]:
            best_level = "classical_only"

    if tls_configured and best_level == "classical_only" and openssl_version_default and not explicit_classical_override:
        best_level = "enabled"

    if not tls_configured:
        best_level = "none"

    return TransportEvidence(
        level=best_level,
        tls_configured=tls_configured,
        checked_files=tuple(checked),
        signals=tuple(signals),
    )
