"""Core schemas for AMASA static-analyzer reporting.

Design rules enforced here (from the project specification):
- One shared, versioned rule catalog is referenced by every engine.
- A missing detector / artifact / failed engine is NEVER reported as
  NOT_FOUND; it is NOT_EVALUATED, ENGINE_ERROR or INCONCLUSIVE.
- Agreement between engines is not ground-truth verification.
"""
from __future__ import annotations

import hashlib
import re
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Optional

ENGINES = ("jadx", "apktool", "androguard")
ENGINE_LABELS = {"jadx": "JADX", "apktool": "Apktool", "androguard": "Androguard"}
SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
_SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_JOB_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{2,63}$")


class ResultStatus(str, Enum):
    FOUND = "FOUND"
    NOT_FOUND = "NOT_FOUND"
    NOT_APPLICABLE = "NOT_APPLICABLE"
    NOT_EVALUATED = "NOT_EVALUATED"
    ENGINE_ERROR = "ENGINE_ERROR"
    INCONCLUSIVE = "INCONCLUSIVE"

    @property
    def is_completed(self) -> bool:
        """A completed, comparable evaluation (found or not found)."""
        return self in (ResultStatus.FOUND, ResultStatus.NOT_FOUND)


class AgreementClass(str, Enum):
    AGREEMENT_3 = "AGREEMENT_3"
    AGREEMENT_2 = "AGREEMENT_2"
    SINGLE_ENGINE = "SINGLE_ENGINE"
    NO_FINDING = "NO_FINDING"
    INSUFFICIENT_DATA = "INSUFFICIENT_DATA"


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def validate_job_id(job_id: str) -> str:
    if not isinstance(job_id, str) or not _JOB_ID_RE.match(job_id):
        raise ValueError(f"Invalid job id: {job_id!r}")
    return job_id


def validate_sha256(value: str) -> str:
    if not isinstance(value, str) or not _SHA256_RE.match(value):
        raise ValueError("APK SHA-256 must be 64 hex characters")
    return value.lower()


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


@dataclass
class Rule:
    rule_id: str
    title: str
    category: str
    cwe: Optional[str]
    masvs: Optional[str]
    severity: str
    description: str
    remediation: str
    applicable_engines: list[str]
    provenance: str = "manual"
    catalog_version: str = "1.0.0"
    review_status: str = "reviewed"
    detector_quality: str = "weak"  # strong|weak|useless (audit 2026-12-27)

    def validate(self) -> "Rule":
        if not re.match(r"^AMASA-[A-Z]+-\d{3}$", self.rule_id):
            raise ValueError(f"Bad rule id {self.rule_id!r}")
        if self.severity not in SEVERITIES:
            raise ValueError(f"{self.rule_id}: bad severity {self.severity!r}")
        if not self.title or not self.category or not self.description or not self.remediation:
            raise ValueError(f"{self.rule_id}: title/category/description/remediation required")
        if self.cwe is not None and not re.match(r"^CWE-\d+$", self.cwe):
            raise ValueError(f"{self.rule_id}: bad CWE {self.cwe!r}")
        bad = [e for e in self.applicable_engines if e not in ENGINES]
        if bad or not self.applicable_engines:
            raise ValueError(f"{self.rule_id}: applicable_engines must be a non-empty subset of {ENGINES}")
        if self.provenance not in ("manual", "dataset_import_reviewed"):
            raise ValueError(f"{self.rule_id}: unknown provenance {self.provenance!r}")
        if self.review_status not in ("reviewed", "pending_review", "deprecated"):
            raise ValueError(f"{self.rule_id}: unknown review_status")
        if self.detector_quality not in ("strong", "weak", "useless"):
            raise ValueError(f"{self.rule_id}: unknown detector_quality")
        return self

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "Rule":
        return cls(**{k: d[k] for k in cls.__dataclass_fields__ if k in d}).validate()


@dataclass
class Evidence:
    """One piece of engine-supplied evidence. `excerpt` is redacted on output."""
    reference: str                      # e.g. "CryptoManager.java:148"
    location: str = ""                  # file/class/method if known
    excerpt: str = ""
    evidence_id: str = ""               # stable id supplied by engine, if any
    kind: str = "observed"              # observed | inferred | manually_verified

    def __post_init__(self):
        if self.kind not in ("observed", "inferred", "manually_verified"):
            raise ValueError(f"Bad evidence kind {self.kind!r}")
        # Coerce text fields so a malformed import (ints, nulls) can
        # never crash redaction/report rendering later.
        for name in ("reference", "location", "excerpt", "evidence_id"):
            value = getattr(self, name)
            setattr(self, name, "" if value is None else str(value))
        if not self.evidence_id:
            seed = f"{self.reference}|{self.location}"
            self.evidence_id = "ev-" + hashlib.sha256(seed.encode()).hexdigest()[:12]

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class EngineResult:
    job_id: str
    apk_sha256: str
    engine: str
    engine_version: str
    rule_id: str
    status: ResultStatus
    evidence: list[Evidence] = field(default_factory=list)
    artifact_location: str = ""
    confidence: Optional[float] = None
    timestamp: str = field(default_factory=utc_now_iso)
    duration_seconds: Optional[float] = None
    error: str = ""                     # error / limitation details
    explanation: str = ""               # analyzer-supplied explanation (G5)
    raw_output_ref: str = ""            # pointer to preserved original output

    def __post_init__(self):
        validate_job_id(self.job_id)
        self.apk_sha256 = validate_sha256(self.apk_sha256)
        if self.engine not in ENGINES:
            raise ValueError(f"Unknown engine {self.engine!r}")
        if not isinstance(self.status, ResultStatus):
            self.status = ResultStatus(self.status)
        # Coerce numeric fields (and reject bools/NaN): a stored
        # confidence of "0.8" must not crash f"{confidence:.2f}" in
        # reports, and True is not a confidence of 1.0.
        for name in ("confidence", "duration_seconds"):
            value = getattr(self, name)
            if value is None:
                continue
            if isinstance(value, bool):
                raise ValueError(f"{name} must be a number")
            try:
                value = float(value)
            except (TypeError, ValueError):
                raise ValueError(f"{name} must be a number") from None
            if value != value or value in (float("inf"), float("-inf")):
                raise ValueError(f"{name} must be finite")
            setattr(self, name, value)
        if self.confidence is not None and not (0.0 <= self.confidence <= 1.0):
            raise ValueError("confidence must be within [0, 1]")
        for name in ("error", "explanation", "raw_output_ref",
                     "artifact_location", "engine_version", "timestamp"):
            value = getattr(self, name)
            setattr(self, name, "" if value is None else str(value))
        if self.status == ResultStatus.FOUND and not self.evidence:
            # A finding without any evidence reference is not explainable.
            raise ValueError(f"{self.rule_id}/{self.engine}: FOUND requires evidence")
        if self.status in (ResultStatus.ENGINE_ERROR, ResultStatus.NOT_EVALUATED,
                           ResultStatus.INCONCLUSIVE) and not self.error:
            self.error = f"{self.status.value}: no further detail supplied by engine"

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["status"] = self.status.value
        return d

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "EngineResult":
        if not isinstance(d, dict):
            raise ValueError("engine result must be a JSON object")
        d = dict(d)
        evidence = d.get("evidence", [])
        if not isinstance(evidence, list) or len(evidence) > 50:
            raise ValueError("evidence must be a list of at most 50 items")
        clean_evidence = []
        for e in evidence:
            if not isinstance(e, dict) or not isinstance(e.get("reference"), str):
                raise ValueError("evidence item needs a string reference")
            clean_evidence.append(Evidence(**{
                k: e[k] for k in Evidence.__dataclass_fields__ if k in e}))
        d["evidence"] = clean_evidence
        for key in ("job_id", "apk_sha256", "engine", "engine_version",
                    "rule_id", "status"):
            if key not in d:
                raise ValueError(f"engine result missing {key}")
        return cls(**{k: d[k] for k in cls.__dataclass_fields__ if k in d})


@dataclass
class Job:
    job_id: str
    apk_name: str
    apk_sha256: str
    package: str = ""
    apk_size_mb: Optional[float] = None
    android_api: str = ""
    created_at: str = field(default_factory=utc_now_iso)
    status: str = "completed"           # queued|running|completed|failed
    synthetic: bool = False             # True for demo fixtures — always labelled
    engine_versions: dict[str, str] = field(default_factory=dict)
    engine_durations: dict[str, Optional[float]] = field(default_factory=dict)
    artifact_coverage: dict[str, dict[str, Any]] = field(default_factory=dict)
    results: list[EngineResult] = field(default_factory=list)
    raw_outputs: dict[str, Any] = field(default_factory=dict)  # preserved originals

    def __post_init__(self):
        validate_job_id(self.job_id)
        self.apk_sha256 = validate_sha256(self.apk_sha256)
        if self.apk_size_mb is not None:
            if isinstance(self.apk_size_mb, bool):
                raise ValueError("apk_size_mb must be a number")
            try:
                self.apk_size_mb = float(self.apk_size_mb)
            except (TypeError, ValueError):
                raise ValueError("apk_size_mb must be a number") from None
        for name in ("engine_versions", "engine_durations",
                     "artifact_coverage", "raw_outputs"):
            if not isinstance(getattr(self, name), dict):
                raise ValueError(f"{name} must be a JSON object")
        if not isinstance(self.results, list):
            raise ValueError("results must be a list")

    def results_for(self, engine: str) -> list[EngineResult]:
        return [r for r in self.results if r.engine == engine]

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["results"] = [r.to_dict() for r in self.results]
        return d

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "Job":
        # Strict shape validation (issue 2, 2026-12-28): a malformed
        # payload must be rejected with 400 at import time, never saved
        # in a state that later crashes the dashboard home page.
        if not isinstance(d, dict):
            raise ValueError("job payload must be a JSON object")
        d = dict(d)
        for key in ("job_id", "apk_name", "apk_sha256"):
            if not isinstance(d.get(key), str) or not d[key]:
                raise ValueError(f"job payload needs a non-empty string {key}")
        if len(d["apk_name"]) > 300:
            raise ValueError("apk_name too long")
        results = d.get("results", [])
        if not isinstance(results, list) or len(results) > 2000:
            raise ValueError("results must be a list of at most 2000 items")
        d["results"] = [EngineResult.from_dict(r) for r in results]
        # Duplicate (engine, rule_id) records are rejected outright
        # (audit 2026-12-30): correlation/compare index results by
        # that key, so a duplicate NOT_FOUND appended after a FOUND
        # could silently hide a finding depending on record order.
        # One record per engine per rule is the schema invariant.
        seen: set[tuple[str, str]] = set()
        duplicates: list[str] = []
        for r in d["results"]:
            key = (r.engine, r.rule_id)
            if key in seen:
                duplicates.append(f"{r.engine}/{r.rule_id}")
            seen.add(key)
        if duplicates:
            raise ValueError(
                "duplicate engine result record(s) for "
                + ", ".join(sorted(set(duplicates)))
                + ": exactly one record per engine per rule is allowed")
        for key in ("engine_versions", "engine_durations",
                    "artifact_coverage", "raw_outputs"):
            if key in d and not isinstance(d[key], dict):
                raise ValueError(f"{key} must be a JSON object")
        if "synthetic" in d and not isinstance(d["synthetic"], bool):
            raise ValueError("synthetic must be a boolean")
        if d.get("status", "completed") not in (
                "queued", "running", "completed", "failed"):
            raise ValueError("unknown job status")
        job = cls(**{k: d[k] for k in cls.__dataclass_fields__ if k in d})
        for r in job.results:
            if r.job_id != job.job_id or r.apk_sha256 != job.apk_sha256:
                raise ValueError("result job_id/apk_sha256 must match the job")
        return job
