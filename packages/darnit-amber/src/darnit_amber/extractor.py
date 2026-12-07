"""Standalone reproducibility signal extraction library (#414, #393).

Zero mandatory dependency on ``darnit`` core: inspects a repository directory
using Python's standard library and emits structured ``ReproSignal`` records
across Layers 1-3 with PROV / RO-Crate alignment metadata.
"""

from __future__ import annotations

import ast
import json
import re
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

from .taxonomy import ReproLayer, Tightness

_SKIP_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        "__pycache__",
        ".mypy_cache",
        ".pytest_cache",
        ".ruff_cache",
        ".tox",
        ".nox",
        ".venv",
        "venv",
        "env",
        "node_modules",
        "dist",
        "build",
        ".eggs",
        "target",
        ".next",
        "vendor",
    }
)

_NON_PROD_DIRS: frozenset[str] = frozenset(
    {"tests", "test", "spec", "specs", "__tests__", "docs", "doc", "examples", "example", "benchmarks"}
)

_MAX_SOURCE_BYTES = 512 * 1024
_MAX_STRUCTURED_BYTES = 2 * 1024 * 1024
_DEFAULT_MAX_FILES = 1200

_TOOLCHAIN_VERSION_RE = re.compile(r"^\d+\.\d+(?:\.\d+)?(?:[-+][\w.]+)?$|^nightly-\d{4}-\d{2}-\d{2}$")
_APT_PINNED_RE = re.compile(r"^[a-z0-9][a-z0-9+.-]*=\S+$")
_ZENODO_RE = re.compile(r"(?:10\.5281/zenodo\.\d+|zenodo\.org/records?/\d+)", re.IGNORECASE)
_DATAVERSE_RE = re.compile(r"10\.7910/DVN/[A-Z0-9]+", re.IGNORECASE)
_FIGSHARE_RE = re.compile(r"10\.6084/m9\.figshare\.\d+", re.IGNORECASE)
_URL_RE = re.compile(r"https?://[^\s\"'<>()\[\]{}]+")
_FLOATING_DATA_URL_RE = re.compile(
    r"(?:raw\.githubusercontent\.com/[^/]+/[^/]+/(?:main|master|HEAD)/|"
    r"github\.com/[^/]+/[^/]+/(?:releases/latest|archive/refs/heads/(?:main|master)))",
    re.IGNORECASE,
)
_LOCAL_HOME_PATH_RE = re.compile(
    r"(?:/(?:Users|home)/([A-Za-z0-9._-]+)(?:/[^\s\"'`]+)?|"
    r"[A-Za-z]:\\+Users\\+([A-Za-z0-9._-]+)(?:\\+[^\s\"'`]+)?)"
)
_SAFE_HOME_OWNERS: frozenset[str] = frozenset({"jovyan", "runner", "user", "example", "alice", "bob"})

_SEED_CALLS: frozenset[str] = frozenset(
    {
        "random.seed",
        "numpy.random.seed",
        "numpy.random.default_rng",
        "torch.manual_seed",
        "torch.cuda.manual_seed",
        "torch.cuda.manual_seed_all",
        "tensorflow.random.set_seed",
        "tensorflow.keras.utils.set_random_seed",
        "jax.random.PRNGKey",
        "jax.random.key",
        "lightning.seed_everything",
        "pytorch_lightning.seed_everything",
        "transformers.set_seed",
        "accelerate.utils.set_seed",
    }
)

_EMPTY_ALLOWED_SEED_CALLS: frozenset[str] = frozenset()

_STOCHASTIC_CALLS: frozenset[str] = frozenset(
    {
        "random.random",
        "random.randint",
        "random.randrange",
        "random.choice",
        "random.choices",
        "random.sample",
        "random.shuffle",
        "random.uniform",
        "random.gauss",
        "numpy.random.rand",
        "numpy.random.randn",
        "numpy.random.randint",
        "numpy.random.normal",
        "numpy.random.uniform",
        "numpy.random.choice",
        "numpy.random.permutation",
        "numpy.random.shuffle",
        "torch.rand",
        "torch.randn",
        "torch.randint",
        "torch.normal",
        "torch.bernoulli",
        "torch.multinomial",
    }
)

_CLOCK_CALLS: frozenset[str] = frozenset(
    {
        "time.time",
        "time.time_ns",
        "datetime.datetime.now",
        "datetime.datetime.utcnow",
        "datetime.datetime.today",
        "datetime.now",
        "datetime.utcnow",
        "datetime.today",
        "os.urandom",
        "uuid.uuid4",
    }
)

_MODULE_ALIAS_CANONICAL: dict[str, str] = {
    "numpy": "numpy",
    "random": "random",
    "torch": "torch",
    "tensorflow": "tensorflow",
    "jax": "jax",
    "time": "time",
    "datetime": "datetime",
    "os": "os",
    "uuid": "uuid",
    "lightning": "lightning",
    "pytorch_lightning": "pytorch_lightning",
    "transformers": "transformers",
    "accelerate": "accelerate",
    "sklearn": "sklearn",
}


@dataclass(frozen=True, slots=True)
class ReproSignal:
    """Typed reproducibility signal with file/line provenance (#414, #393)."""

    signal_id: str
    layer: ReproLayer
    category: str
    polarity: Literal["positive", "negative", "neutral"]
    min_tightness: Tightness
    message: str
    file: str
    line: int | None = None
    snippet: str | None = None
    confidence: float = 0.8
    prov_role: str = ""
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        """Convert to JSON-serializable dictionary."""
        return {
            "signal_id": self.signal_id,
            "layer": self.layer.value,
            "category": self.category,
            "polarity": self.polarity,
            "min_tightness": self.min_tightness.value,
            "message": self.message,
            "file": self.file,
            "line": self.line,
            "snippet": self.snippet,
            "confidence": self.confidence,
            "prov_role": self.prov_role,
            "metadata": dict(self.metadata),
        }


@dataclass
class ExtractionReport:
    """Result of scanning a repository for reproducibility signals."""

    root: str
    signals: list[ReproSignal] = field(default_factory=list)
    files_scanned: int = 0
    files_skipped: int = 0

    def by_layer(self, layer: ReproLayer) -> list[ReproSignal]:
        """Return signals belonging to ``layer``."""
        return [s for s in self.signals if s.layer is layer]

    def summary(self) -> dict[str, Any]:
        """Return counts grouped by layer and polarity."""
        by_polarity: dict[str, int] = {"positive": 0, "negative": 0, "neutral": 0}
        by_layer: dict[str, int] = {layer.value: 0 for layer in ReproLayer}
        for sig in self.signals:
            by_polarity[sig.polarity] = by_polarity.get(sig.polarity, 0) + 1
            by_layer[sig.layer.value] = by_layer.get(sig.layer.value, 0) + 1
        return {
            "total_signals": len(self.signals),
            "files_scanned": self.files_scanned,
            "files_skipped": self.files_skipped,
            "by_polarity": by_polarity,
            "by_layer": by_layer,
        }

    def to_dict(self) -> dict[str, Any]:
        """Serialize entire report for tool output or standalone export."""
        return {
            "root": self.root,
            "summary": self.summary(),
            "signals": [s.to_dict() for s in self.signals],
        }


def _safe_read_text(root_resolved: Path, target: Path, *, max_bytes: int = _MAX_SOURCE_BYTES) -> str | None:
    """Safely read text within ``root_resolved``, rejecting symlinks and oversized files."""
    if target.is_symlink():
        return None
    try:
        resolved = target.resolve()
        if not resolved.is_relative_to(root_resolved):
            return None
        if resolved.stat().st_size > max_bytes:
            return None
        return resolved.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        return None


def _is_non_prod_path(rel_posix: str) -> bool:
    parts = [p.lower() for p in Path(rel_posix).parts]
    if any(part in _NON_PROD_DIRS for part in parts[:-1]):
        return True
    name = parts[-1] if parts else ""
    return name.startswith("test_") or name.endswith("_test.py") or name.endswith("_test.r")


def _strip_hash_comment(line: str) -> str:
    stripped = line.lstrip()
    if stripped.startswith("#"):
        return ""
    idx = line.find(" #")
    if idx != -1:
        return line[:idx].rstrip()
    return line


def _walk_repo_files(root: Path, root_resolved: Path, *, max_files: int) -> tuple[list[tuple[str, Path]], int]:
    """Collect bounded regular files within repository root."""
    collected: list[tuple[str, Path]] = []
    skipped = 0
    stack: list[Path] = [root]

    while stack and len(collected) < max_files:
        current = stack.pop()
        try:
            entries = sorted(current.iterdir(), key=lambda p: p.name, reverse=True)
        except OSError:
            skipped += 1
            continue

        for entry in entries:
            if entry.is_symlink():
                skipped += 1
                continue
            try:
                resolved = entry.resolve()
                if not resolved.is_relative_to(root_resolved):
                    skipped += 1
                    continue
            except OSError:
                skipped += 1
                continue

            if entry.is_dir():
                name = entry.name
                if name in _SKIP_DIRS:
                    continue
                # Allow .github, .binder, .dvc, .mvn, .cargo while skipping other dotfiles
                if name.startswith(".") and name not in {".github", ".binder", ".dvc"}:
                    continue
                stack.append(entry)
            elif entry.is_file():
                if len(collected) >= max_files:
                    skipped += 1
                    break
                try:
                    rel = entry.relative_to(root).as_posix()
                except ValueError:
                    skipped += 1
                    continue
                collected.append((rel, entry))

    collected.sort(key=lambda item: item[0])
    return collected, skipped


def _extract_layer1_ecosystem(
    root_resolved: Path,
    files_by_rel: dict[str, Path],
) -> list[ReproSignal]:
    """Extract R, Julia, Rust/Python toolchain, and repo2docker/Binder signals."""
    signals: list[ReproSignal] = []

    # 1. R renv.lock & DESCRIPTION
    if "renv.lock" in files_by_rel:
        text = _safe_read_text(root_resolved, files_by_rel["renv.lock"], max_bytes=_MAX_STRUCTURED_BYTES)
        if text is not None:
            try:
                data = json.loads(text)
            except json.JSONDecodeError as exc:
                signals.append(
                    ReproSignal(
                        signal_id="l1.lockfile.renv_malformed",
                        layer=ReproLayer.BUILD,
                        category="dependency_pinning",
                        polarity="neutral",
                        min_tightness=Tightness.RUNS_TO_COMPLETION,
                        message=f"renv.lock could not be parsed as JSON ({exc.msg})",
                        file="renv.lock",
                        confidence=0.7,
                        prov_role="prov:Entity/softwareEnvironment",
                    )
                )
            else:
                r_ver = data.get("R", {}).get("Version") if isinstance(data.get("R"), dict) else None
                pkg_count = len(data.get("Packages", {})) if isinstance(data.get("Packages"), dict) else 0
                signals.append(
                    ReproSignal(
                        signal_id="l1.lockfile.renv",
                        layer=ReproLayer.BUILD,
                        category="dependency_pinning",
                        polarity="positive",
                        min_tightness=Tightness.WITHIN_TOLERANCE,
                        message=f"renv.lock locks R ({r_ver or 'unknown'}) and {pkg_count} package(s)",
                        file="renv.lock",
                        confidence=0.85,
                        prov_role="prov:Entity/softwareEnvironment",
                        metadata={"r_version": r_ver, "package_count": pkg_count},
                    )
                )
    elif "DESCRIPTION" in files_by_rel and "pak.lock" not in files_by_rel:
        desc = _safe_read_text(root_resolved, files_by_rel["DESCRIPTION"])
        if desc and re.search(r"^(?:Imports|Depends)\s*:", desc, re.MULTILINE):
            is_cran_pkg = bool(re.search(r"^Package\s*:", desc, re.MULTILINE))
            signals.append(
                ReproSignal(
                    signal_id="l1.manifest.r_package_no_lock" if is_cran_pkg else "l1.manifest.r_unpinned",
                    layer=ReproLayer.BUILD,
                    category="dependency_pinning",
                    polarity="neutral" if is_cran_pkg else "negative",
                    min_tightness=Tightness.WITHIN_TOLERANCE,
                    message=(
                        "R DESCRIPTION defines a publishable package without renv.lock (typical for libraries; commit renv.lock for reproducible analysis)"
                        if is_cran_pkg
                        else "R DESCRIPTION declares dependencies without renv.lock or pak.lock"
                    ),
                    file="DESCRIPTION",
                    confidence=0.75,
                    prov_role="prov:Entity/softwareEnvironment",
                )
            )

    # 2. Julia Project.toml / Manifest.toml / Manifest-v*.toml
    julia_manifests = sorted(
        rel for rel in files_by_rel if re.fullmatch(r"(?:[^/]+/)*Manifest(?:-v[\d.]+)?\.toml", rel)
    )
    if julia_manifests:
        mf_rel = julia_manifests[0]
        mf_text = _safe_read_text(root_resolved, files_by_rel[mf_rel], max_bytes=_MAX_STRUCTURED_BYTES)
        julia_ver: str | None = None
        if mf_text:
            try:
                parsed = tomllib.loads(mf_text)
                julia_ver = parsed.get("julia_version")
            except tomllib.TOMLDecodeError:
                pass
        signals.append(
            ReproSignal(
                signal_id="l1.lockfile.julia_manifest",
                layer=ReproLayer.BUILD,
                category="dependency_pinning",
                polarity="positive",
                min_tightness=Tightness.WITHIN_TOLERANCE,
                message=f"Julia {mf_rel} locks exact package commits/UUIDs"
                + (f" (Julia {julia_ver})" if julia_ver else ""),
                file=mf_rel,
                confidence=0.85,
                prov_role="prov:Entity/softwareEnvironment",
                metadata={"julia_version": julia_ver},
            )
        )
    elif "Project.toml" in files_by_rel:
        proj_text = _safe_read_text(root_resolved, files_by_rel["Project.toml"])
        if proj_text:
            try:
                proj = tomllib.loads(proj_text)
            except tomllib.TOMLDecodeError:
                proj = {}
            if isinstance(proj.get("deps"), dict) and proj["deps"]:
                signals.append(
                    ReproSignal(
                        signal_id="l1.manifest.julia_unpinned",
                        layer=ReproLayer.BUILD,
                        category="dependency_pinning",
                        polarity="negative",
                        min_tightness=Tightness.WITHIN_TOLERANCE,
                        message="Julia Project.toml declares [deps] without Manifest.toml lockfile",
                        file="Project.toml",
                        confidence=0.8,
                        prov_role="prov:Entity/softwareEnvironment",
                    )
                )

    # 3. Rust toolchain pinning
    for tc_rel in ("rust-toolchain.toml", "rust-toolchain"):
        if tc_rel not in files_by_rel:
            continue
        tc_text = _safe_read_text(root_resolved, files_by_rel[tc_rel])
        if tc_text is None:
            continue
        channel: str | None = None
        try:
            tc_toml = tomllib.loads(tc_text)
            raw_chan = tc_toml.get("toolchain", {}).get("channel")
            if isinstance(raw_chan, str):
                channel = raw_chan.strip()
        except tomllib.TOMLDecodeError:
            first_line = next(
                (ln.strip() for ln in tc_text.splitlines() if ln.strip() and not ln.strip().startswith("#")), ""
            )
            channel = first_line or None

        if channel and _TOOLCHAIN_VERSION_RE.match(channel):
            signals.append(
                ReproSignal(
                    signal_id="l1.toolchain.rust_pinned",
                    layer=ReproLayer.BUILD,
                    category="toolchain",
                    polarity="positive",
                    min_tightness=Tightness.WITHIN_TOLERANCE,
                    message=f"{tc_rel} pins Rust toolchain to {channel}",
                    file=tc_rel,
                    confidence=0.85,
                    prov_role="prov:Entity/softwareEnvironment",
                )
            )
        elif channel:
            signals.append(
                ReproSignal(
                    signal_id="l1.toolchain.rust_floating",
                    layer=ReproLayer.BUILD,
                    category="toolchain",
                    polarity="negative",
                    min_tightness=Tightness.WITHIN_TOLERANCE,
                    message=f"{tc_rel} declares floating Rust channel '{channel}'",
                    file=tc_rel,
                    confidence=0.85,
                    prov_role="prov:Entity/softwareEnvironment",
                )
            )

    # 4. Python / Node / polyglot runtime version pins
    for pin_rel, label in (
        (".python-version", "Python version pin"),
        ("runtime.txt", "Binder/Heroku runtime version"),
        (".tool-versions", "asdf runtime versions"),
        ("mise.toml", "mise toolchain config"),
        (".nvmrc", "Node version pin"),
        ("global.json", ".NET SDK version pin"),
    ):
        if pin_rel in files_by_rel:
            signals.append(
                ReproSignal(
                    signal_id="l1.toolchain.runtime_declared",
                    layer=ReproLayer.BUILD,
                    category="toolchain",
                    polarity="positive",
                    min_tightness=Tightness.RUNS_TO_COMPLETION,
                    message=f"{pin_rel} declares {label}",
                    file=pin_rel,
                    confidence=0.75,
                    prov_role="prov:Entity/softwareEnvironment",
                )
            )

    # 5. repo2docker / Binder environment files (root or binder/ or .binder/)
    binder_files = sorted(
        rel
        for rel in files_by_rel
        if rel.startswith(("binder/", ".binder/"))
        and Path(rel).name
        in {
            "environment.yml",
            "environment.yaml",
            "requirements.txt",
            "Dockerfile",
            "install.R",
            "apt.txt",
            "runtime.txt",
            "Project.toml",
        }
    )
    if binder_files:
        signals.append(
            ReproSignal(
                signal_id="l1.env.binder_repo2docker",
                layer=ReproLayer.BUILD,
                category="build_environment",
                polarity="positive",
                min_tightness=Tightness.RUNS_TO_COMPLETION,
                message=f"repo2docker/Binder configuration detected ({', '.join(binder_files[:4])})",
                file=binder_files[0],
                confidence=0.8,
                prov_role="ro_crate:SoftwareApplication",
                metadata={"files": binder_files},
            )
        )

    for apt_rel in ("apt.txt", "binder/apt.txt", ".binder/apt.txt"):
        if apt_rel not in files_by_rel:
            continue
        apt_text = _safe_read_text(root_resolved, files_by_rel[apt_rel])
        if not apt_text:
            continue
        unpinned_pkgs: list[tuple[int, str]] = []
        for idx, raw in enumerate(apt_text.splitlines(), 1):
            pkg = _strip_hash_comment(raw).strip()
            if pkg and not _APT_PINNED_RE.match(pkg):
                unpinned_pkgs.append((idx, pkg))
        if unpinned_pkgs:
            apt_line, first_pkg = unpinned_pkgs[0]
            signals.append(
                ReproSignal(
                    signal_id="l1.env.apt_unpinned",
                    layer=ReproLayer.BUILD,
                    category="dependency_pinning",
                    polarity="negative",
                    min_tightness=Tightness.WITHIN_TOLERANCE,
                    message=f"{apt_rel} lists {len(unpinned_pkgs)} unpinned apt package(s), e.g. '{first_pkg}'",
                    file=apt_rel,
                    line=apt_line,
                    snippet=first_pkg,
                    confidence=0.8,
                    prov_role="prov:Entity/softwareEnvironment",
                )
            )

    return signals


_POSITIVE_BUILD_FLAGS: tuple[tuple[str, str, str], ...] = (
    ("SOURCE_DATE_EPOCH", "l1.build.source_date_epoch", "SOURCE_DATE_EPOCH normalizes build timestamps"),
    ("-ffile-prefix-map", "l1.build.prefix_map", "-ffile-prefix-map strips build host paths"),
    ("-fdebug-prefix-map", "l1.build.prefix_map", "-fdebug-prefix-map strips debug paths"),
    ("-fmacro-prefix-map", "l1.build.prefix_map", "-fmacro-prefix-map strips macro paths"),
    ("-Wl,--build-id=none", "l1.build.build_id_none", "-Wl,--build-id=none strips nondeterministic linker build IDs"),
    ("-trimpath", "l1.build.go_trimpath", "-trimpath removes filesystem paths from compiled Go binaries"),
    ("-deterministic", "l1.build.dotnet_deterministic", "-deterministic enables reproducible .NET compilation"),
    ("CARGO_INCREMENTAL=0", "l1.build.cargo_nonincremental", "CARGO_INCREMENTAL=0 avoids incremental state variance"),
    ("reprotest", "l1.build.reprotest", "reprotest verifies build output equivalence"),
    ("diffoscope", "l1.build.diffoscope", "diffoscope inspects build artifacts for differences"),
)

_NEGATIVE_BUILD_FLAG_PATTERNS: tuple[tuple[re.Pattern[str], str, str], ...] = (
    (
        re.compile(r"(?:^|\s)-D(?:__DATE__|__TIME__)\b"),
        "l1.build.date_macro_define",
        "Build script defines __DATE__/__TIME__ macro",
    ),
    (
        re.compile(r"(?:-D\S+|ldflags\b[^\n]*)\$\(shell\s+date\b"),
        "l1.build.shell_date_inject",
        "Build embeds current date via $(shell date ...)",
    ),
    (
        re.compile(r"(?:^|\s)-march=native(?:\s|$)"),
        "l1.build.march_native",
        "-march=native couples binary output to host CPU",
    ),
    (
        re.compile(r"(?:^|\s)-mtune=native(?:\s|$)"),
        "l1.build.mtune_native",
        "-mtune=native couples binary output to host CPU",
    ),
    (
        re.compile(r"(?:^|\s)-ffast-math(?:\s|$)"),
        "l1.build.ffast_math",
        "-ffast-math permits non-deterministic FP reassociation",
    ),
)


def _extract_layer1_build_flags(
    root_resolved: Path,
    files: list[tuple[str, Path]],
) -> list[ReproSignal]:
    """Scan build scripts, Makefiles, and CI workflows for reproducibility flags."""
    signals: list[ReproSignal] = []
    build_names = {"Makefile", "GNUmakefile", "CMakeLists.txt", "meson.build", "Justfile", "justfile", "setup.py"}

    for rel, path in files:
        if _is_non_prod_path(rel):
            continue
        name = path.name
        is_ci = rel.startswith(".github/workflows/") and name.endswith((".yml", ".yaml"))
        is_build = name in build_names or name.endswith((".mk", ".cmake", ".sh"))
        if not (is_ci or is_build):
            continue

        text = _safe_read_text(root_resolved, path)
        if text is None:
            continue

        seen_pos: set[str] = set()
        seen_neg: set[str] = set()
        for line_no, raw in enumerate(text.splitlines(), 1):
            clean = _strip_hash_comment(raw)
            if not clean:
                continue
            for token, sig_id, msg in _POSITIVE_BUILD_FLAGS:
                if sig_id not in seen_pos and token in clean:
                    seen_pos.add(sig_id)
                    signals.append(
                        ReproSignal(
                            signal_id=sig_id,
                            layer=ReproLayer.BUILD,
                            category="compiler_flags",
                            polarity="positive",
                            min_tightness=Tightness.BIT_FOR_BIT,
                            message=f"{msg} in {rel}",
                            file=rel,
                            line=line_no,
                            snippet=clean.strip()[:120],
                            confidence=0.8,
                            prov_role="prov:Activity/build",
                        )
                    )
            for pattern, sig_id, msg in _NEGATIVE_BUILD_FLAG_PATTERNS:
                if sig_id not in seen_neg and pattern.search(clean):
                    seen_neg.add(sig_id)
                    signals.append(
                        ReproSignal(
                            signal_id=sig_id,
                            layer=ReproLayer.BUILD,
                            category="compiler_flags",
                            polarity="negative",
                            min_tightness=Tightness.BIT_FOR_BIT
                            if sig_id == "l1.build.ffast_math"
                            else Tightness.WITHIN_TOLERANCE,
                            message=f"{msg} ({rel}:{line_no})",
                            file=rel,
                            line=line_no,
                            snippet=clean.strip()[:120],
                            confidence=0.8,
                            prov_role="prov:Activity/build",
                        )
                    )

    return signals


def _extract_layer2_workflows(
    root_resolved: Path,
    files: list[tuple[str, Path]],
    files_by_rel: dict[str, Path],
) -> list[ReproSignal]:
    """Detect declarative workflow orchestrators and pipeline lockfiles (deduped per engine)."""
    signals: list[ReproSignal] = []
    seen_workflows: dict[str, tuple[str, bool, list[str]]] = {}

    def _record_wf(sig_id: str, rel: str, isolated: bool) -> None:
        if sig_id not in seen_workflows:
            seen_workflows[sig_id] = (rel, isolated, [rel])
        else:
            primary, prev_iso, all_files = seen_workflows[sig_id]
            all_files.append(rel)
            # Prefer root entrypoint if seen
            if "/" not in rel and "/" in primary:
                primary = rel
            seen_workflows[sig_id] = (primary, prev_iso or isolated, all_files)

    for rel, path in files:
        if _is_non_prod_path(rel):
            continue
        name = path.name
        if name == "Snakefile" or name.endswith(".smk"):
            text = _safe_read_text(root_resolved, path) or ""
            isolated = bool(re.search(r"^\s*(?:container|singularity|conda)\s*:", text, re.MULTILINE))
            _record_wf("l2.workflow.snakemake", rel, isolated)
        elif name == "nextflow.config" or name.endswith(".nf"):
            text = _safe_read_text(root_resolved, path) or ""
            isolated = bool(re.search(r"(?:docker|singularity|podman|apptainer)\.enabled\s*=\s*true", text))
            _record_wf("l2.workflow.nextflow", rel, isolated)
        elif name.endswith(".cwl"):
            text = _safe_read_text(root_resolved, path) or ""
            if "cwlVersion" in text:
                _record_wf("l2.workflow.cwl", rel, False)
        elif name == "_targets.R":
            _record_wf("l2.workflow.r_targets", rel, False)

    wf_labels = {
        "l2.workflow.snakemake": ("Snakemake workflow", " with container/conda isolation"),
        "l2.workflow.nextflow": ("Nextflow workflow", " with container engine enabled"),
        "l2.workflow.cwl": ("CWL workflow definition", ""),
        "l2.workflow.r_targets": ("R targets pipeline", ""),
    }
    for sig_id, (primary, isolated, all_files) in seen_workflows.items():
        base_label, iso_suffix = wf_labels[sig_id]
        extra = f" ({len(all_files)} file(s))" if len(all_files) > 1 else ""
        signals.append(
            ReproSignal(
                signal_id=sig_id,
                layer=ReproLayer.EXECUTION,
                category="workflow",
                polarity="positive",
                min_tightness=Tightness.RUNS_TO_COMPLETION,
                message=f"{base_label} detected ({primary}){extra}" + (iso_suffix if isolated else ""),
                file=primary,
                confidence=0.85,
                prov_role="ro_crate:ComputationalWorkflow",
                metadata={"file_count": len(all_files), "files": all_files[:5], "isolated": isolated},
            )
        )

    if "dvc.yaml" in files_by_rel:
        if "dvc.lock" in files_by_rel:
            signals.append(
                ReproSignal(
                    signal_id="l2.workflow.dvc_locked",
                    layer=ReproLayer.EXECUTION,
                    category="workflow",
                    polarity="positive",
                    min_tightness=Tightness.WITHIN_TOLERANCE,
                    message="DVC pipeline (dvc.yaml) is locked with exact input/output hashes (dvc.lock)",
                    file="dvc.lock",
                    confidence=0.9,
                    prov_role="prov:Activity/execution",
                )
            )
        else:
            signals.append(
                ReproSignal(
                    signal_id="l2.workflow.dvc_unlocked",
                    layer=ReproLayer.EXECUTION,
                    category="workflow",
                    polarity="neutral",
                    min_tightness=Tightness.WITHIN_TOLERANCE,
                    message="dvc.yaml defines pipeline stages without dvc.lock recorded hashes",
                    file="dvc.yaml",
                    confidence=0.75,
                    prov_role="ro_crate:ComputationalWorkflow",
                )
            )

    return signals


def _resolve_call_name(node: ast.expr, aliases: dict[str, str]) -> str:
    """Resolve an AST call target or attribute chain using module import aliases."""
    parts: list[str] = []
    cur: ast.expr | None = node
    while isinstance(cur, ast.Attribute):
        parts.append(cur.attr)
        cur = cur.value
    if isinstance(cur, ast.Name):
        parts.append(aliases.get(cur.id, cur.id))
        return ".".join(reversed(parts))
    return ""


def _expr_uses_clock(expr: ast.expr, aliases: dict[str, str]) -> bool:
    """Return True if an expression calls a wall-clock or OS-entropy function."""
    for sub in ast.walk(expr):
        if isinstance(sub, ast.Call):
            cname = _resolve_call_name(sub.func, aliases)
            if cname in _CLOCK_CALLS:
                return True
    return False


def _collect_import_aliases(tree: ast.AST) -> dict[str, str]:
    aliases: dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                asname = alias.asname or alias.name.split(".")[0]
                root_pkg = alias.name.split(".")[0]
                if root_pkg in _MODULE_ALIAS_CANONICAL or alias.asname:
                    aliases[asname] = alias.name if alias.asname else root_pkg
        elif isinstance(node, ast.ImportFrom) and node.module:
            for alias in node.names:
                asname = alias.asname or alias.name
                aliases[asname] = f"{node.module}.{alias.name}"
    return aliases


def _collect_python_docstring_lines(tree: ast.AST) -> set[int]:
    """Collect 1-based line numbers spanned by Python module/class/function docstrings."""
    lines: set[int] = set()
    for node in ast.walk(tree):
        body = getattr(node, "body", None)
        if isinstance(body, list) and body:
            first = body[0]
            if (
                isinstance(first, ast.Expr)
                and isinstance(first.value, ast.Constant)
                and isinstance(first.value.value, str)
            ):
                end = getattr(first, "end_lineno", first.lineno) or first.lineno
                lines.update(range(first.lineno, end + 1))
    return lines


def _extract_python_code_without_docstrings(code: str) -> str:
    """Blank out docstring lines in Python code while keeping line numbers aligned."""
    try:
        tree = ast.parse(code)
    except SyntaxError:
        return code
    doc_lines = _collect_python_docstring_lines(tree)
    if not doc_lines:
        return code
    return "\n".join("" if idx in doc_lines else line for idx, line in enumerate(code.splitlines(), 1))


def _is_script_entrypoint_name(rel: str) -> bool:
    stem = Path(rel).stem.lower()
    return stem == "main" or stem.startswith(("train", "run", "eval", "prepare", "experiment", "predict", "infer"))


_PATH_OUTPUT_SINKS: frozenset[str] = frozenset(
    {"open", "pathlib.Path", "Path", "torch.save", "json.dump", "pickle.dump"}
)
_PATH_OUTPUT_METHODS: frozenset[str] = frozenset({"to_csv", "to_parquet", "to_json", "save", "savefig", "write_text"})
_UNSORTED_DIR_CALLS: frozenset[str] = frozenset({"os.listdir", "glob.glob", "glob.iglob"})


def _analyze_python_source(
    rel: str,
    code: str,
    *,
    is_non_prod: bool,
    is_notebook: bool = False,
    cell_label: str = "",
) -> tuple[list[ReproSignal], bool, list[tuple[int, str, bool]]]:
    """Analyze Python code via AST.

    Returns ``(signals, has_seed, stochastic_calls)`` where each stochastic
    tuple is ``(line_no, call_name, in_entrypoint_or_notebook)``.
    """
    signals: list[ReproSignal] = []
    has_seed = False
    stochastic_calls: list[tuple[int, str, bool]] = []

    try:
        tree = ast.parse(code)
    except SyntaxError:
        return signals, False, stochastic_calls

    aliases = _collect_import_aliases(tree)
    script_file = is_notebook or _is_script_entrypoint_name(rel)

    # Track AST nodes wrapped cleanly inside sorted(...) or inside FunctionDef/ClassDef
    sorted_arg_ids: set[int] = set()
    func_node_ids: set[int] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "sorted" and node.args:
            for sub in ast.walk(node.args[0]):
                sorted_arg_ids.add(id(sub))
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            for child in ast.walk(node):
                if child is not node:
                    func_node_ids.add(id(child))

    for node in ast.walk(tree):
        # Assignments like torch.backends.cudnn.benchmark = True / deterministic = True
        if isinstance(node, ast.Assign):
            for target in node.targets:
                tname = _resolve_call_name(target, aliases)
                if tname == "torch.backends.cudnn.deterministic" and isinstance(node.value, ast.Constant):
                    if node.value.value is True:
                        signals.append(
                            ReproSignal(
                                signal_id="l2.determinism.cudnn_deterministic",
                                layer=ReproLayer.EXECUTION,
                                category="determinism_config",
                                polarity="positive",
                                min_tightness=Tightness.BIT_FOR_BIT,
                                message=f"cuDNN deterministic mode enabled in {rel}{cell_label}",
                                file=rel,
                                line=node.lineno,
                                confidence=0.85,
                                prov_role="prov:Activity/execution",
                            )
                        )
                    elif node.value.value is False and not is_non_prod:
                        signals.append(
                            ReproSignal(
                                signal_id="l2.determinism.cudnn_disabled",
                                layer=ReproLayer.EXECUTION,
                                category="determinism_config",
                                polarity="negative",
                                min_tightness=Tightness.WITHIN_TOLERANCE,
                                message=f"cuDNN deterministic mode explicitly disabled in {rel}{cell_label}",
                                file=rel,
                                line=node.lineno,
                                confidence=0.9,
                                prov_role="prov:Activity/execution",
                            )
                        )
                elif tname == "torch.backends.cudnn.benchmark" and isinstance(node.value, ast.Constant):
                    if node.value.value is False:
                        signals.append(
                            ReproSignal(
                                signal_id="l2.determinism.cudnn_benchmark_off",
                                layer=ReproLayer.EXECUTION,
                                category="determinism_config",
                                polarity="positive",
                                min_tightness=Tightness.BIT_FOR_BIT,
                                message=f"cuDNN benchmark autotuner disabled in {rel}{cell_label}",
                                file=rel,
                                line=node.lineno,
                                confidence=0.85,
                                prov_role="prov:Activity/execution",
                            )
                        )
                    elif node.value.value is True and not is_non_prod:
                        signals.append(
                            ReproSignal(
                                signal_id="l2.determinism.cudnn_benchmark_on",
                                layer=ReproLayer.EXECUTION,
                                category="determinism_config",
                                polarity="negative",
                                min_tightness=Tightness.BIT_FOR_BIT,
                                message=f"cuDNN benchmark=True enables non-deterministic kernel selection ({rel}:{node.lineno}{cell_label})",
                                file=rel,
                                line=node.lineno,
                                confidence=0.85,
                                prov_role="prov:Activity/execution",
                            )
                        )

        if not isinstance(node, ast.Call):
            continue

        cname = _resolve_call_name(node.func, aliases)
        if not cname:
            continue

        # 1. Explicit seeding calls & local Generator instances
        is_gen_manual_seed = cname.endswith(".manual_seed") and cname != "torch.cuda.manual_seed"
        is_random_instance = cname == "random.Random" and bool(node.args)
        if cname in _SEED_CALLS or is_gen_manual_seed or is_random_instance:
            seed_arg = (
                node.args[0] if node.args else next((kw.value for kw in node.keywords if kw.arg in {"seed", "a"}), None)
            )
            if seed_arg is None or (isinstance(seed_arg, ast.Constant) and seed_arg.value is None):
                if not is_non_prod:
                    signals.append(
                        ReproSignal(
                            signal_id="l2.rng.broken_seed",
                            layer=ReproLayer.EXECUTION,
                            category="rng_seeding",
                            polarity="negative",
                            min_tightness=Tightness.WITHIN_TOLERANCE,
                            message=f"{cname}() called without a seed (resolves non-deterministically) in {rel}:{node.lineno}{cell_label}",
                            file=rel,
                            line=node.lineno,
                            confidence=0.9,
                            prov_role="prov:Activity/execution",
                        )
                    )
            elif _expr_uses_clock(seed_arg, aliases):
                if not is_non_prod:
                    signals.append(
                        ReproSignal(
                            signal_id="l2.rng.broken_seed",
                            layer=ReproLayer.EXECUTION,
                            category="rng_seeding",
                            polarity="negative",
                            min_tightness=Tightness.WITHIN_TOLERANCE,
                            message=f"{cname}() seeded from wall-clock/urandom in {rel}:{node.lineno}{cell_label}",
                            file=rel,
                            line=node.lineno,
                            confidence=0.95,
                            prov_role="prov:Activity/execution",
                        )
                    )
            else:
                has_seed = True
                signals.append(
                    ReproSignal(
                        signal_id="l2.rng.seeded",
                        layer=ReproLayer.EXECUTION,
                        category="rng_seeding",
                        polarity="positive",
                        min_tightness=Tightness.WITHIN_TOLERANCE,
                        message=f"Explicit RNG seed set via {cname} in {rel}:{node.lineno}{cell_label}",
                        file=rel,
                        line=node.lineno,
                        confidence=0.85,
                        prov_role="prov:Activity/execution",
                    )
                )
            continue

        # 2. torch.use_deterministic_algorithms / tf determinism
        if cname == "torch.use_deterministic_algorithms":
            arg0 = node.args[0] if node.args else next((kw.value for kw in node.keywords if kw.arg == "mode"), None)
            if isinstance(arg0, ast.Constant) and arg0.value is False and not is_non_prod:
                signals.append(
                    ReproSignal(
                        signal_id="l2.determinism.disabled",
                        layer=ReproLayer.EXECUTION,
                        category="determinism_config",
                        polarity="negative",
                        min_tightness=Tightness.WITHIN_TOLERANCE,
                        message=f"torch.use_deterministic_algorithms(False) explicitly disables determinism ({rel}:{node.lineno}{cell_label})",
                        file=rel,
                        line=node.lineno,
                        confidence=0.95,
                        prov_role="prov:Activity/execution",
                    )
                )
            elif isinstance(arg0, ast.Constant) and arg0.value is True:
                signals.append(
                    ReproSignal(
                        signal_id="l2.determinism.torch_deterministic",
                        layer=ReproLayer.EXECUTION,
                        category="determinism_config",
                        polarity="positive",
                        min_tightness=Tightness.BIT_FOR_BIT,
                        message=f"PyTorch deterministic algorithms enabled in {rel}:{node.lineno}{cell_label}",
                        file=rel,
                        line=node.lineno,
                        confidence=0.9,
                        prov_role="prov:Activity/execution",
                    )
                )
        elif cname == "tensorflow.config.experimental.enable_op_determinism":
            signals.append(
                ReproSignal(
                    signal_id="l2.determinism.tf_deterministic",
                    layer=ReproLayer.EXECUTION,
                    category="determinism_config",
                    polarity="positive",
                    min_tightness=Tightness.BIT_FOR_BIT,
                    message=f"TensorFlow op determinism enabled in {rel}:{node.lineno}{cell_label}",
                    file=rel,
                    line=node.lineno,
                    confidence=0.9,
                    prov_role="prov:Activity/execution",
                )
            )

        # 3. PyTorch DataLoader(shuffle=True) without generator/worker_init_fn
        if cname == "torch.utils.data.DataLoader" and not is_non_prod:
            shuffle_kw = next((kw.value for kw in node.keywords if kw.arg == "shuffle"), None)
            if isinstance(shuffle_kw, ast.Constant) and shuffle_kw.value is True:
                kw_names = {kw.arg for kw in node.keywords if kw.arg}
                if "generator" not in kw_names and "worker_init_fn" not in kw_names:
                    signals.append(
                        ReproSignal(
                            signal_id="l2.determinism.dataloader_unseeded",
                            layer=ReproLayer.EXECUTION,
                            category="determinism_config",
                            polarity="negative",
                            min_tightness=Tightness.BIT_FOR_BIT,
                            message=f"DataLoader(shuffle=True) without generator or worker_init_fn in {rel}:{node.lineno}{cell_label}",
                            file=rel,
                            line=node.lineno,
                            confidence=0.8,
                            prov_role="prov:Activity/execution",
                        )
                    )

        # 4. Wall-clock / uuid inside artifact output paths or savers
        method_attr = node.func.attr if isinstance(node.func, ast.Attribute) else ""
        if not is_non_prod and (cname in _PATH_OUTPUT_SINKS or method_attr in _PATH_OUTPUT_METHODS):
            if any(_expr_uses_clock(arg, aliases) for arg in node.args):
                signals.append(
                    ReproSignal(
                        signal_id="l2.nondeterminism.clock_in_output_path",
                        layer=ReproLayer.EXECUTION,
                        category="determinism_config",
                        polarity="negative",
                        min_tightness=Tightness.BIT_FOR_BIT,
                        message=f"Wall-clock/UUID expression used in output path/sink {cname or method_attr}() at {rel}:{node.lineno}{cell_label}",
                        file=rel,
                        line=node.lineno,
                        confidence=0.8,
                        prov_role="prov:Entity/outputData",
                    )
                )

        # 5. Unsorted os.listdir / glob.glob (filesystem-order dependence)
        if not is_non_prod and cname in _UNSORTED_DIR_CALLS and id(node) not in sorted_arg_ids:
            signals.append(
                ReproSignal(
                    signal_id="l2.nondeterminism.unsorted_glob",
                    layer=ReproLayer.EXECUTION,
                    category="determinism_config",
                    polarity="negative",
                    min_tightness=Tightness.BIT_FOR_BIT,
                    message=f"{cname}() not wrapped in sorted() depends on filesystem iteration order ({rel}:{node.lineno}{cell_label})",
                    file=rel,
                    line=node.lineno,
                    confidence=0.75,
                    prov_role="prov:Activity/execution",
                )
            )

        # 6. sklearn train_test_split random_state
        in_entrypoint = script_file or id(node) not in func_node_ids
        if cname == "sklearn.model_selection.train_test_split":
            rs_kw = next((kw.value for kw in node.keywords if kw.arg == "random_state"), None)
            if rs_kw is not None and not (isinstance(rs_kw, ast.Constant) and rs_kw.value is None):
                has_seed = True
            elif not is_non_prod:
                stochastic_calls.append((node.lineno, "train_test_split(random_state=None)", in_entrypoint))

        # 7. Track stochastic sampling calls (aggregated later across repo)
        if cname in _STOCHASTIC_CALLS and not is_non_prod:
            # Skip np.random.default_rng(42).normal(...) etc. -- only count global module calls
            stochastic_calls.append((node.lineno, cname, in_entrypoint))

    return signals, has_seed, stochastic_calls


def _strip_ipython_magics(cell_source: str) -> str:
    """Replace leading IPython %/! magic lines with blank lines to preserve line numbers."""
    out: list[str] = []
    for line in cell_source.splitlines():
        stripped = line.lstrip()
        if stripped.startswith(("%", "!")):
            out.append("")
        else:
            out.append(line)
    return "\n".join(out)


def _extract_notebook_signals(
    rel: str,
    raw_json: str,
    *,
    is_non_prod: bool,
) -> tuple[list[ReproSignal], bool, list[tuple[int, str, bool]], list[str]]:
    """Parse a Jupyter notebook as JSON: analyze code cells, hygiene, and paths."""
    signals: list[ReproSignal] = []
    has_seed = False
    stochastic_calls: list[tuple[int, str, bool]] = []
    code_texts: list[str] = []

    try:
        nb = json.loads(raw_json)
    except json.JSONDecodeError:
        return signals, False, stochastic_calls, code_texts

    cells = nb.get("cells")
    if not isinstance(cells, list):
        return signals, False, stochastic_calls, code_texts

    metadata = nb.get("metadata") if isinstance(nb.get("metadata"), dict) else {}
    if isinstance(metadata.get("papermill"), dict):
        signals.append(
            ReproSignal(
                signal_id="l2.workflow.papermill_notebook",
                layer=ReproLayer.EXECUTION,
                category="workflow",
                polarity="positive",
                min_tightness=Tightness.RUNS_TO_COMPLETION,
                message=f"Notebook carries Papermill parameterized execution metadata ({rel})",
                file=rel,
                confidence=0.85,
                prov_role="ro_crate:ComputationalWorkflow",
            )
        )

    exec_counts: list[int | None] = []
    for idx, cell in enumerate(cells, 1):
        if not isinstance(cell, dict) or cell.get("cell_type") != "code":
            continue
        src = cell.get("source", "")
        code = "".join(src) if isinstance(src, list) else str(src)
        code_texts.append(code)
        ec = cell.get("execution_count")
        exec_counts.append(ec if isinstance(ec, int) else None)

        clean_code = _strip_ipython_magics(code)
        cell_sigs, cell_seed, cell_stoch = _analyze_python_source(
            rel, clean_code, is_non_prod=is_non_prod, is_notebook=True, cell_label=f" [cell {idx}]"
        )
        signals.extend(cell_sigs)
        has_seed = has_seed or cell_seed
        stochastic_calls.extend(cell_stoch)

    # Notebook execution hygiene check
    if not is_non_prod and exec_counts:
        non_null = [c for c in exec_counts if c is not None]
        if non_null:
            is_monotonic = all(b > a for a, b in zip(non_null, non_null[1:], strict=False))
            has_gaps_unexecuted = any(c is None for c in exec_counts)
            if not is_monotonic or has_gaps_unexecuted:
                reason = "non-sequential execution counts" if not is_monotonic else "partially executed cells"
                signals.append(
                    ReproSignal(
                        signal_id="l2.notebook.out_of_order",
                        layer=ReproLayer.EXECUTION,
                        category="notebook_hygiene",
                        polarity="negative",
                        min_tightness=Tightness.BIT_FOR_BIT,
                        message=f"{rel} has {reason} ({non_null[:6]})",
                        file=rel,
                        confidence=0.8,
                        prov_role="prov:Activity/execution",
                    )
                )

    return signals, has_seed, stochastic_calls, code_texts


def _extract_r_julia_and_env_signals(
    root_resolved: Path,
    files: list[tuple[str, Path]],
    files_by_rel: dict[str, Path],
) -> tuple[list[ReproSignal], bool]:
    """Scan R, Julia, config/env files for RNG seeds, env determinism, and paths."""
    signals: list[ReproSignal] = []
    any_non_py_seed = False

    for attr_rel in (".gitattributes", ".pre-commit-config.yaml"):
        if attr_rel in files_by_rel:
            txt = _safe_read_text(root_resolved, files_by_rel[attr_rel]) or ""
            if "nbstripout" in txt:
                signals.append(
                    ReproSignal(
                        signal_id="l2.notebook.nbstripout",
                        layer=ReproLayer.EXECUTION,
                        category="notebook_hygiene",
                        polarity="positive",
                        min_tightness=Tightness.RUNS_TO_COMPLETION,
                        message=f"nbstripout configured in {attr_rel} for clean notebook hygiene",
                        file=attr_rel,
                        confidence=0.8,
                        prov_role="prov:Plan",
                    )
                )

    env_vars_positive: tuple[tuple[re.Pattern[str], str, str], ...] = (
        (
            re.compile(r"PYTHONHASHSEED\s*[:=]\s*['\"]?\d+['\"]?"),
            "l2.determinism.pythonhashseed",
            "Pinned PYTHONHASHSEED",
        ),
        (
            re.compile(r"CUBLAS_WORKSPACE_CONFIG\s*[:=]\s*['\"]?:(?:4096|16):8['\"]?"),
            "l2.determinism.cublas_workspace",
            "Deterministic CUBLAS_WORKSPACE_CONFIG",
        ),
        (re.compile(r"TF_DETERMINISTIC_OPS\s*[:=]\s*['\"]?1['\"]?"), "l2.determinism.tf_env", "TF_DETERMINISTIC_OPS=1"),
    )

    for rel, path in files:
        is_non_prod = _is_non_prod_path(rel)
        suffix = path.suffix.lower()
        name = path.name

        # R / RMarkdown / Quarto
        if suffix in {".r", ".rmd", ".qmd"}:
            text = _safe_read_text(root_resolved, path)
            if not text:
                continue
            for ln_no, raw in enumerate(text.splitlines(), 1):
                clean = _strip_hash_comment(raw)
                if not clean:
                    continue
                if re.search(r"\bset\.seed\s*\(\s*(?:Sys\.time\(|proc\.time\(|\))", clean):
                    if not is_non_prod:
                        signals.append(
                            ReproSignal(
                                signal_id="l2.rng.broken_seed",
                                layer=ReproLayer.EXECUTION,
                                category="rng_seeding",
                                polarity="negative",
                                min_tightness=Tightness.WITHIN_TOLERANCE,
                                message=f"Non-deterministic R set.seed() call in {rel}:{ln_no}",
                                file=rel,
                                line=ln_no,
                                snippet=clean.strip()[:100],
                                confidence=0.9,
                                prov_role="prov:Activity/execution",
                            )
                        )
                elif re.search(r"\bset\.seed\s*\([^)]+\)", clean) and not is_non_prod:
                    any_non_py_seed = True
                    signals.append(
                        ReproSignal(
                            signal_id="l2.rng.seeded",
                            layer=ReproLayer.EXECUTION,
                            category="rng_seeding",
                            polarity="positive",
                            min_tightness=Tightness.WITHIN_TOLERANCE,
                            message=f"R set.seed() detected in {rel}:{ln_no}",
                            file=rel,
                            line=ln_no,
                            snippet=clean.strip()[:100],
                            confidence=0.85,
                            prov_role="prov:Activity/execution",
                        )
                    )

        # Julia (strip #= ... =# block comments before line scanning)
        elif suffix == ".jl":
            text = _safe_read_text(root_resolved, path)
            if not text:
                continue
            stripped_block = re.sub(r"#=.*?=#", lambda m: "\n" * m.group(0).count("\n"), text, flags=re.DOTALL)
            for ln_no, raw in enumerate(stripped_block.splitlines(), 1):
                clean = _strip_hash_comment(raw)
                if re.search(r"\b(?:Random\.seed!|StableRNG)\s*\(", clean) and not is_non_prod:
                    any_non_py_seed = True
                    signals.append(
                        ReproSignal(
                            signal_id="l2.rng.seeded",
                            layer=ReproLayer.EXECUTION,
                            category="rng_seeding",
                            polarity="positive",
                            min_tightness=Tightness.WITHIN_TOLERANCE,
                            message=f"Julia deterministic RNG configured in {rel}:{ln_no}",
                            file=rel,
                            line=ln_no,
                            snippet=clean.strip()[:100],
                            confidence=0.85,
                            prov_role="prov:Activity/execution",
                        )
                    )

        # CI / Dockerfile / shell / env determinism variables
        if (
            rel.startswith(".github/workflows/")
            or name.startswith("Dockerfile")
            or suffix in {".sh", ".env"}
            or name == "nextflow.config"
        ):
            text = _safe_read_text(root_resolved, path)
            if text:
                for ln_no, raw in enumerate(text.splitlines(), 1):
                    clean = _strip_hash_comment(raw)
                    if not clean:
                        continue
                    if re.search(r"PYTHONHASHSEED\s*[:=]\s*['\"]?random['\"]?", clean) and not is_non_prod:
                        signals.append(
                            ReproSignal(
                                signal_id="l2.determinism.pythonhashseed_random",
                                layer=ReproLayer.EXECUTION,
                                category="determinism_config",
                                polarity="negative",
                                min_tightness=Tightness.WITHIN_TOLERANCE,
                                message=f"PYTHONHASHSEED=random disables hash determinism in {rel}:{ln_no}",
                                file=rel,
                                line=ln_no,
                                confidence=0.9,
                                prov_role="prov:Activity/execution",
                            )
                        )
                    for pat, sig_id, msg in env_vars_positive:
                        if pat.search(clean):
                            signals.append(
                                ReproSignal(
                                    signal_id=sig_id,
                                    layer=ReproLayer.EXECUTION,
                                    category="determinism_config",
                                    polarity="positive",
                                    min_tightness=Tightness.BIT_FOR_BIT,
                                    message=f"{msg} in {rel}:{ln_no}",
                                    file=rel,
                                    line=ln_no,
                                    confidence=0.85,
                                    prov_role="prov:Activity/execution",
                                )
                            )

    return signals, any_non_py_seed


def _scan_text_urls_and_paths(
    rel: str,
    text: str,
    *,
    is_non_prod: bool,
    is_executable: bool,
) -> list[ReproSignal]:
    """Check a text body (code, notebook code cells, scripts, or workflows) for data URLs and host paths."""
    signals: list[ReproSignal] = []
    seen_ids: set[str] = set()

    for ln_no, raw in enumerate(text.splitlines(), 1):
        clean = _strip_hash_comment(raw)
        if not clean:
            continue

        # Archived DOI signals
        if "l2.data.archived_doi" not in seen_ids and (
            _ZENODO_RE.search(clean) or _DATAVERSE_RE.search(clean) or _FIGSHARE_RE.search(clean)
        ):
            seen_ids.add("l2.data.archived_doi")
            signals.append(
                ReproSignal(
                    signal_id="l2.data.archived_doi",
                    layer=ReproLayer.EXECUTION,
                    category="data_lineage",
                    polarity="positive",
                    min_tightness=Tightness.WITHIN_TOLERANCE,
                    message=f"Persistent archival data identifier referenced in {rel}:{ln_no}",
                    file=rel,
                    line=ln_no,
                    confidence=0.85,
                    prov_role="prov:Entity/inputData",
                )
            )

        # Floating mutable URLs in executable scripts / notebooks / workflows
        if is_executable and not is_non_prod and "l2.data.unpinned_url" not in seen_ids:
            for url in _URL_RE.findall(clean):
                if _FLOATING_DATA_URL_RE.search(url):
                    seen_ids.add("l2.data.unpinned_url")
                    signals.append(
                        ReproSignal(
                            signal_id="l2.data.unpinned_url",
                            layer=ReproLayer.EXECUTION,
                            category="data_lineage",
                            polarity="negative",
                            min_tightness=Tightness.WITHIN_TOLERANCE,
                            message=f"Mutable branch/latest remote fetch URL in {rel}:{ln_no}: {url[:80]}",
                            file=rel,
                            line=ln_no,
                            snippet=url[:100],
                            confidence=0.8,
                            prov_role="prov:Entity/inputData",
                        )
                    )
                    break

        # Hardcoded personal user filesystem paths
        if not is_non_prod and is_executable and "l2.env.hardcoded_home_path" not in seen_ids:
            match = _LOCAL_HOME_PATH_RE.search(clean)
            if match:
                owner = (match.group(1) or match.group(2) or "").lower()
                if owner not in _SAFE_HOME_OWNERS:
                    seen_ids.add("l2.env.hardcoded_home_path")
                    signals.append(
                        ReproSignal(
                            signal_id="l2.env.hardcoded_home_path",
                            layer=ReproLayer.EXECUTION,
                            category="environment_portability",
                            polarity="negative",
                            min_tightness=Tightness.RUNS_TO_COMPLETION,
                            message=f"Hardcoded host user path in {rel}:{ln_no}: {match.group(0)[:60]}",
                            file=rel,
                            line=ln_no,
                            snippet=match.group(0)[:80],
                            confidence=0.8,
                            prov_role="prov:Entity/inputData",
                        )
                    )

    return signals


def _extract_data_and_provenance_signals(
    root_resolved: Path,
    files: list[tuple[str, Path]],
    files_by_rel: dict[str, Path],
) -> list[ReproSignal]:
    """Extract DVC files, scholarly/RO-Crate metadata (#393), and script URL/path signals."""
    signals: list[ReproSignal] = []

    dvc_files = [rel for rel in files_by_rel if rel.endswith(".dvc") and not rel.startswith(".dvc/")]
    if dvc_files:
        signals.append(
            ReproSignal(
                signal_id="l2.data.dvc_tracked",
                layer=ReproLayer.EXECUTION,
                category="data_lineage",
                polarity="positive",
                min_tightness=Tightness.WITHIN_TOLERANCE,
                message=f"Content-addressed data tracked via {len(dvc_files)} .dvc pointer file(s)",
                file=dvc_files[0],
                confidence=0.9,
                prov_role="prov:Entity/inputData",
                metadata={"count": len(dvc_files)},
            )
        )

    for meta_file, sig_id, label in (
        ("ro-crate-metadata.json", "l3.provenance.ro_crate", "RO-Crate metadata"),
        ("CITATION.cff", "l3.provenance.citation_cff", "CITATION.cff scholarly citation"),
        ("codemeta.json", "l3.provenance.codemeta", "CodeMeta software metadata"),
        (".zenodo.json", "l3.provenance.zenodo", "Zenodo archive metadata"),
        ("datapackage.json", "l3.provenance.datapackage", "Frictionless Data Package"),
    ):
        if meta_file in files_by_rel:
            signals.append(
                ReproSignal(
                    signal_id=sig_id,
                    layer=ReproLayer.ANALYSIS,
                    category="provenance",
                    polarity="positive",
                    min_tightness=Tightness.RUNS_TO_COMPLETION,
                    message=f"{label} present ({meta_file})",
                    file=meta_file,
                    confidence=0.85,
                    prov_role="ro_crate:Dataset",
                )
            )

    exec_suffixes = {".py", ".r", ".rmd", ".qmd", ".jl", ".sh", ".smk", ".nf", ".cwl", ".yml", ".yaml", ".toml"}
    for rel, path in files:
        if path.suffix.lower() not in exec_suffixes and path.name not in {"Snakefile", "Makefile", "Dockerfile"}:
            continue
        if rel.endswith(".ipynb"):
            continue  # notebook code cells scanned separately with JSON filtering
        text = _safe_read_text(root_resolved, path)
        if text is None:
            continue
        is_non_prod = _is_non_prod_path(rel)
        is_exec = path.suffix.lower() in {".py", ".r", ".jl", ".sh", ".smk", ".nf"} or path.name == "Snakefile"
        scan_text = _extract_python_code_without_docstrings(text) if path.suffix == ".py" else text
        signals.extend(_scan_text_urls_and_paths(rel, scan_text, is_non_prod=is_non_prod, is_executable=is_exec))

    return signals


def _has_experiment_surface(files: list[tuple[str, Path]]) -> bool:
    """Return True if the repository contains runnable experiment or workflow artifacts."""
    exp_names = {"Snakefile", "main.nf", "dvc.yaml", "_targets.R", "Dockerfile"}
    for rel, path in files:
        if _is_non_prod_path(rel):
            continue
        if path.name in exp_names or path.suffix.lower() in {".ipynb", ".smk", ".nf", ".cwl"}:
            return True
        if rel.startswith(("binder/", ".binder/")):
            return True
    return False


def extract_signals(repo_path: str | Path, *, max_files: int = _DEFAULT_MAX_FILES) -> ExtractionReport:
    """Extract structured reproducibility signals across Layers 1-3 (#414)."""
    root = Path(repo_path)
    root_resolved = root.resolve()
    if not root.is_dir():
        return ExtractionReport(root=str(root))

    files, skipped = _walk_repo_files(root, root_resolved, max_files=max_files)
    files_by_rel = dict(files)

    signals: list[ReproSignal] = []
    signals.extend(_extract_layer1_ecosystem(root_resolved, files_by_rel))
    signals.extend(_extract_layer1_build_flags(root_resolved, files))
    signals.extend(_extract_layer2_workflows(root_resolved, files, files_by_rel))

    non_py_sigs, any_non_py_seed = _extract_r_julia_and_env_signals(root_resolved, files, files_by_rel)
    signals.extend(non_py_sigs)

    any_py_seed = False
    repo_stochastic: list[tuple[str, int, str, bool]] = []

    for rel, path in files:
        is_non_prod = _is_non_prod_path(rel)
        if path.suffix == ".py":
            text = _safe_read_text(root_resolved, path)
            if text is None:
                continue
            py_sigs, seeded, stoch = _analyze_python_source(rel, text, is_non_prod=is_non_prod)
            signals.extend(py_sigs)
            any_py_seed = any_py_seed or seeded
            for ln_no, cname, in_entry in stoch:
                repo_stochastic.append((rel, ln_no, cname, in_entry))
        elif path.suffix == ".ipynb":
            raw_nb = _safe_read_text(root_resolved, path, max_bytes=_MAX_STRUCTURED_BYTES)
            if raw_nb is None:
                continue
            nb_sigs, seeded, stoch, code_texts = _extract_notebook_signals(rel, raw_nb, is_non_prod=is_non_prod)
            signals.extend(nb_sigs)
            any_py_seed = any_py_seed or seeded
            for ln_no, cname, in_entry in stoch:
                repo_stochastic.append((rel, ln_no, cname, in_entry))
            for code in code_texts:
                signals.extend(_scan_text_urls_and_paths(rel, code, is_non_prod=is_non_prod, is_executable=True))

    # Repo-wide stochastic check: only fail when non-test code has experiment entrypoints or top-level
    # stochastic calls with ZERO seeding; pure reusable libraries emit neutral advisories.
    if repo_stochastic and not any_py_seed and not any_non_py_seed:
        has_exp = _has_experiment_surface(files)
        entrypoint_calls = [(r, ln, c) for r, ln, c, in_entry in repo_stochastic if in_entry]
        if entrypoint_calls or has_exp:
            first_rel, first_line, first_call = (entrypoint_calls or [(r, ln, c) for r, ln, c, _ in repo_stochastic])[0]
            signals.append(
                ReproSignal(
                    signal_id="l2.rng.no_repo_seeding",
                    layer=ReproLayer.EXECUTION,
                    category="rng_seeding",
                    polarity="negative",
                    min_tightness=Tightness.WITHIN_TOLERANCE,
                    message=(
                        f"Stochastic calls found ({len(repo_stochastic)} location(s), e.g. "
                        f"{first_call} in {first_rel}:{first_line}) with no RNG seeding in the repository"
                    ),
                    file=first_rel,
                    line=first_line,
                    snippet=first_call,
                    confidence=0.75,
                    prov_role="prov:Activity/execution",
                    metadata={"sample_calls": [f"{r}:{ln} ({c})" for r, ln, c, _ in repo_stochastic[:5]]},
                )
            )
        else:
            first_rel, first_line, first_call, _ = repo_stochastic[0]
            signals.append(
                ReproSignal(
                    signal_id="l2.rng.library_unseeded_note",
                    layer=ReproLayer.EXECUTION,
                    category="rng_seeding",
                    polarity="neutral",
                    min_tightness=Tightness.WITHIN_TOLERANCE,
                    message=(
                        f"Library functions use stochastic RNG ({first_call} in {first_rel}:{first_line}) without global seeding "
                        "(expected for libraries; downstream experiment callers should pass explicit seeds/generators)"
                    ),
                    file=first_rel,
                    line=first_line,
                    snippet=first_call,
                    confidence=0.7,
                    prov_role="prov:Activity/execution",
                )
            )

    signals.extend(_extract_data_and_provenance_signals(root_resolved, files, files_by_rel))

    return ExtractionReport(
        root=str(root),
        signals=signals,
        files_scanned=len(files),
        files_skipped=skipped,
    )
