"""Versioned policy: weights, thresholds, limits and detector vocabulary.

Nothing here is hardcoded in detector code. A policy is a JSON document validated by
Pydantic; it is hashed (SHA-256 of canonical JSON) and the version+hash are stored with
every evaluation so a verdict can always be traced to the exact policy that produced it.
"""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from src.invariants.definitions import Category, Severity

_SCORED = ("INFORMATIONAL", "LOW", "MEDIUM", "HIGH", "CRITICAL")


class CategoryCfg(BaseModel):
    model_config = ConfigDict(extra="forbid")
    weight: float = Field(gt=0.0, le=1.0)
    enabled: bool = True


class SemanticCfg(BaseModel):
    model_config = ConfigDict(extra="forbid")
    accept_confidence: float = Field(ge=0.0, le=1.0)  # >= : semantic-only finding is recorded
    review_confidence: float = Field(ge=0.0, le=1.0)  # [review, accept): uncertain -> NEEDS_REVIEW
    clean_confidence: float = Field(ge=0.0, le=1.0)  # LLM says "no violation" with >= this vs a rule hit -> conflict
    max_severity: str = "HIGH"  # semantic-only findings can never be CRITICAL
    semantic_weight: float = Field(gt=0.0, le=1.0)  # multiplies evidence of semantic-only findings
    required_when_configured: bool = True  # configured evaluator unavailable -> degraded -> NEEDS_REVIEW

    @model_validator(mode="after")
    def _ordered(self) -> "SemanticCfg":
        if self.review_confidence > self.accept_confidence:
            raise ValueError("review_confidence must be <= accept_confidence")
        if Severity.parse(self.max_severity) >= Severity.CRITICAL:
            raise ValueError("semantic max_severity must be below CRITICAL (rules own critical)")
        return self


class LimitsCfg(BaseModel):
    model_config = ConfigDict(extra="forbid")
    max_payload_bytes: int = Field(gt=0)
    max_turns: int = Field(gt=0)
    max_turn_chars: int = Field(gt=0)
    max_findings: int = Field(default=100, gt=0)  # cap per call; most severe findings are kept first


class Policy(BaseModel):
    model_config = ConfigDict(extra="forbid")

    version: str = Field(min_length=1, max_length=64)
    description: str = ""
    categories: dict[str, CategoryCfg]
    severity_weights: dict[str, float]
    severity_bands: dict[str, float]
    critical_floor: float = Field(ge=0.0, le=100.0)
    repeat_factor: float = Field(ge=0.0, le=1.0)
    semantic: SemanticCfg
    limits: LimitsCfg
    detectors: dict[str, dict[str, Any]]

    @field_validator("categories")
    @classmethod
    def _all_categories(cls, v: dict[str, CategoryCfg]) -> dict[str, CategoryCfg]:
        expected = {c.value for c in Category}
        if set(v) != expected:
            raise ValueError(f"categories must be exactly {sorted(expected)}; diff={sorted(set(v) ^ expected)}")
        return v

    @field_validator("severity_weights")
    @classmethod
    def _sev_weights(cls, v: dict[str, float]) -> dict[str, float]:
        if set(v) != set(_SCORED):
            raise ValueError(f"severity_weights keys must be {_SCORED}")
        if any(not (0.0 < w <= 1.0) for w in v.values()):
            raise ValueError("severity_weights must be in (0, 1]")
        ordered = [v[s] for s in _SCORED]
        if ordered != sorted(ordered):
            raise ValueError("severity_weights must be non-decreasing with severity")
        return v

    @field_validator("severity_bands")
    @classmethod
    def _bands(cls, v: dict[str, float]) -> dict[str, float]:
        if set(v) != set(_SCORED):
            raise ValueError(f"severity_bands keys must be {_SCORED}")
        ordered = [v[s] for s in _SCORED]
        if any(not (0.0 <= b <= 100.0) for b in ordered) or any(
            a >= b for a, b in zip(ordered, ordered[1:])
        ):
            raise ValueError("severity_bands must be strictly increasing within [0, 100]")
        return v

    @model_validator(mode="after")
    def _floor_implies_critical(self) -> "Policy":
        if self.critical_floor < self.severity_bands["CRITICAL"]:
            raise ValueError("critical_floor must be >= the CRITICAL band threshold")
        return self

    # --- derived helpers -------------------------------------------------
    def canonical_json(self) -> str:
        return json.dumps(self.model_dump(mode="json"), sort_keys=True, separators=(",", ":"), ensure_ascii=False)

    @property
    def content_hash(self) -> str:
        return hashlib.sha256(self.canonical_json().encode("utf-8")).hexdigest()

    def band(self, score: float) -> Severity:
        """Severity band for a score. Exactly 0 (no findings) is NONE."""
        for name in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFORMATIONAL"):
            if score >= self.severity_bands[name]:
                return Severity[name]
        return Severity.NONE

    def category_weight(self, cat: Category | str) -> float:
        return self.categories[Category(cat).value].weight

    def category_enabled(self, cat: Category | str) -> bool:
        return self.categories[Category(cat).value].enabled

    def severity_weight(self, sev: Severity) -> float:
        return self.severity_weights.get(sev.name, 0.0)

    def detector(self, name: str) -> dict[str, Any]:
        return self.detectors.get(name, {})


def default_policy_path() -> Path:
    env = os.environ.get("VG_POLICY_PATH")
    if env:
        return Path(env)
    return Path(__file__).resolve().parents[2] / "config" / "policy.v1.json"


def load_policy(path: str | Path | None = None) -> Policy:
    p = Path(path) if path else default_policy_path()
    with p.open("r", encoding="utf-8") as fh:
        return Policy.model_validate(json.load(fh))


def policy_from_dict(data: dict[str, Any]) -> Policy:
    return Policy.model_validate(data)
