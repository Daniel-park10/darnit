"""Reproducibility target taxonomy: layer x tightness model (#415).

Models the two axes along which reproducibility claims differ:

1. ``ReproLayer`` — what stage of the scientific lifecycle is evaluated:
   - ``BUILD`` (``layer1``): source -> built tool / environment
   - ``EXECUTION`` (``layer2``): built tool + inputs -> outputs
   - ``ANALYSIS`` (``layer3``): outputs -> conclusions / provenance

2. ``Tightness`` — how closely independent runs must agree:
   - ``RUNS_TO_COMPLETION``: executes cleanly without crashing or undeclared inputs
   - ``WITHIN_TOLERANCE``: stochastic / floating-point outputs stay statistically consistent
   - ``BIT_FOR_BIT``: identical output bytes / digests across independent runs
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Any


class ReproLayer(str, Enum):
    """Stage of the reproducibility lifecycle."""

    BUILD = "layer1"
    EXECUTION = "layer2"
    ANALYSIS = "layer3"


class Tightness(str, Enum):
    """Required agreement level across independent runs."""

    RUNS_TO_COMPLETION = "runs-to-completion"
    WITHIN_TOLERANCE = "within-tolerance"
    BIT_FOR_BIT = "bit-for-bit"

    @property
    def rank(self) -> int:
        """Return ordinal strictness rank (1 = weakest, 3 = strongest)."""
        return _TIGHTNESS_RANK[self]

    def is_at_least(self, required: Tightness) -> bool:
        """Return True if this tightness tier is at least as strict as ``required``."""
        return self.rank >= required.rank


_TIGHTNESS_RANK: dict[Tightness, int] = {
    Tightness.RUNS_TO_COMPLETION: 1,
    Tightness.WITHIN_TOLERANCE: 2,
    Tightness.BIT_FOR_BIT: 3,
}

_LAYER_ALIASES: dict[str, ReproLayer] = {
    "layer1": ReproLayer.BUILD,
    "l1": ReproLayer.BUILD,
    "build": ReproLayer.BUILD,
    "layer2": ReproLayer.EXECUTION,
    "l2": ReproLayer.EXECUTION,
    "execution": ReproLayer.EXECUTION,
    "exec": ReproLayer.EXECUTION,
    "layer3": ReproLayer.ANALYSIS,
    "l3": ReproLayer.ANALYSIS,
    "analysis": ReproLayer.ANALYSIS,
    "conclusions": ReproLayer.ANALYSIS,
}

_TIGHTNESS_ALIASES: dict[str, Tightness] = {
    "runs-to-completion": Tightness.RUNS_TO_COMPLETION,
    "runs_to_completion": Tightness.RUNS_TO_COMPLETION,
    "runs": Tightness.RUNS_TO_COMPLETION,
    "within-tolerance": Tightness.WITHIN_TOLERANCE,
    "within_tolerance": Tightness.WITHIN_TOLERANCE,
    "tolerance": Tightness.WITHIN_TOLERANCE,
    "statistical": Tightness.WITHIN_TOLERANCE,
    "bit-for-bit": Tightness.BIT_FOR_BIT,
    "bit_for_bit": Tightness.BIT_FOR_BIT,
    "bitwise": Tightness.BIT_FOR_BIT,
    "exact": Tightness.BIT_FOR_BIT,
}

ALL_LAYERS: frozenset[ReproLayer] = frozenset(ReproLayer)


def parse_layer(value: str) -> ReproLayer | None:
    """Parse a layer identifier or alias, returning None when unrecognized."""
    return _LAYER_ALIASES.get(value.strip().lower())


def parse_tightness(value: str) -> Tightness | None:
    """Parse a tightness identifier or alias, returning None when unrecognized."""
    return _TIGHTNESS_ALIASES.get(value.strip().lower())


def _parse_layers_value(raw: Any) -> frozenset[ReproLayer] | None:
    if raw is None:
        return None
    if isinstance(raw, str):
        parsed = parse_layer(raw)
        return frozenset({parsed}) if parsed is not None else None
    if isinstance(raw, (list, tuple, set, frozenset)):
        layers: set[ReproLayer] = set()
        for item in raw:
            if isinstance(item, ReproLayer):
                layers.add(item)
            elif isinstance(item, str):
                parsed = parse_layer(item)
                if parsed is not None:
                    layers.add(parsed)
        return frozenset(layers) if layers else None
    return None


@dataclass(frozen=True)
class ReproTarget:
    """Resolved reproducibility target for a repository or single control."""

    layers: frozenset[ReproLayer] = ALL_LAYERS
    tightness: Tightness = Tightness.WITHIN_TOLERANCE
    source: str = "default"

    def applies_to(self, layer: ReproLayer, min_tightness: Tightness) -> bool:
        """Return True when a check/signal for ``(layer, min_tightness)`` applies."""
        if layer not in self.layers:
            return False
        return self.tightness.is_at_least(min_tightness)

    def to_dict(self) -> dict[str, Any]:
        """Serialize target for evidence dictionaries."""
        return {
            "layers": sorted(layer.value for layer in self.layers),
            "tightness": self.tightness.value,
            "source": self.source,
        }


DEFAULT_TARGET = ReproTarget()


def resolve_repro_target(
    project_context: dict[str, Any] | None = None,
    step_config: dict[str, Any] | None = None,
) -> ReproTarget:
    """Resolve active ``(layers, tightness)`` from step config or project context.

    Resolution priority:
    1. Explicit ``step_config`` overrides (``target_layer``/``target_layers``, ``tightness``).
    2. ``project_context["reproducibility"]`` or ``project_context["amber"]`` dict.
    3. Conservative default: all layers enabled, ``within-tolerance`` tightness.
    """
    layers = ALL_LAYERS
    tightness = Tightness.WITHIN_TOLERANCE
    source = "default"

    ctx_block: dict[str, Any] | None = None
    if isinstance(project_context, dict):
        for key in ("reproducibility", "amber"):
            candidate = project_context.get(key)
            if isinstance(candidate, dict):
                ctx_block = candidate
                break

    if ctx_block is not None:
        parsed_layers = _parse_layers_value(ctx_block.get("layers") or ctx_block.get("layer"))
        if parsed_layers is not None:
            layers = parsed_layers
            source = "project_context"
        raw_t = ctx_block.get("tightness")
        if isinstance(raw_t, Tightness):
            tightness = raw_t
            source = "project_context"
        elif isinstance(raw_t, str):
            parsed_t = parse_tightness(raw_t)
            if parsed_t is not None:
                tightness = parsed_t
                source = "project_context"

    if isinstance(step_config, dict):
        parsed_layers = _parse_layers_value(step_config.get("target_layers") or step_config.get("target_layer"))
        if parsed_layers is not None:
            layers = parsed_layers
            source = "step_config"
        raw_t = step_config.get("tightness")
        if isinstance(raw_t, Tightness):
            tightness = raw_t
            source = "step_config"
        elif isinstance(raw_t, str):
            parsed_t = parse_tightness(raw_t)
            if parsed_t is not None:
                tightness = parsed_t
                source = "step_config"

    return ReproTarget(layers=layers, tightness=tightness, source=source)
