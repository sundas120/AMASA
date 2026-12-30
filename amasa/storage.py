"""Filesystem job store with strict job isolation."""
from __future__ import annotations

import json
from pathlib import Path

from .compare import Comparison, comparison_pdf_bytes, validate_compare_id
from .models import Job, validate_job_id
from .reports import REPORT_FILES, atomic_write_bytes, generate_all_reports
from .redaction import redact, redact_obj
from .risk import compute_risk


class JobStore:
    def __init__(self, root: str | Path):
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=True)

    def _job_dir(self, job_id: str) -> Path:
        validate_job_id(job_id)  # rejects ../ and other traversal attempts
        path = (self.root / job_id).resolve()
        if self.root.resolve() not in path.parents:
            raise ValueError("Job path escapes store root")
        return path

    def save(self, job: Job, generate_reports: bool = True) -> Path:
        # Mask secrets BEFORE anything is written to disk (issue 4):
        # evidence excerpts can contain the very keys the scan found.
        for r in job.results:
            r.explanation = redact(r.explanation)
            r.error = redact(r.error)
            r.raw_output_ref = redact(r.raw_output_ref)
            for ev in r.evidence:
                ev.excerpt = redact(ev.excerpt)
                ev.reference = redact(ev.reference)
                ev.location = redact(ev.location)
        job.raw_outputs = redact_obj(
            job.raw_outputs if isinstance(job.raw_outputs, dict) else {})
        if isinstance(job.artifact_coverage, dict):
            job.artifact_coverage = redact_obj(job.artifact_coverage)
        # Risk Engine runs before correlation and report generation.
        job.raw_outputs["risk_engine"] = compute_risk(job)
        job_dir = self._job_dir(job.job_id)
        job_dir.mkdir(parents=True, exist_ok=True)
        # Unique temp file + atomic rename (audit 2026-12-30): a fixed
        # "job.json.tmp" name races under concurrent saves of the same
        # job (interleaved writes / a rename stealing the other's tmp).
        atomic_write_bytes(
            job_dir / "job.json",
            json.dumps(job.to_dict(), indent=2, sort_keys=True).encode("utf-8"))
        if generate_reports:
            generate_all_reports(job, job_dir / "reports")
        return job_dir

    def load(self, job_id: str) -> Job:
        path = self._job_dir(job_id) / "job.json"
        if not path.exists():
            raise FileNotFoundError(f"No such job: {job_id}")
        return Job.from_dict(json.loads(path.read_text(encoding="utf-8")))

    def exists(self, job_id: str) -> bool:
        try:
            return (self._job_dir(job_id) / "job.json").exists()
        except ValueError:
            return False

    def list_jobs(self) -> list[str]:
        return sorted(p.name for p in self.root.iterdir()
                      if p.is_dir() and (p / "job.json").exists())

    def report_path(self, job_id: str, report_name: str) -> Path:
        if report_name not in REPORT_FILES.values():
            raise ValueError(f"Unknown report {report_name!r}")
        path = self._job_dir(job_id) / "reports" / report_name
        if not path.exists():
            job = self.load(job_id)  # regenerate on demand from stored records
            generate_all_reports(job, path.parent)
        return path


class ComparisonStore:
    """Stored comparisons under <store>/comparisons/<compare_id>/.

    compare_id is strictly validated (cmp- + 16 hex) with the same
    path-traversal protection as jobs. Evidence is redacted before
    anything is written.
    """

    def __init__(self, root: str | Path):
        self.root = Path(root) / "comparisons"
        self.root.mkdir(parents=True, exist_ok=True)

    def _compare_dir(self, compare_id: str) -> Path:
        validate_compare_id(compare_id)  # rejects ../ traversal
        path = (self.root / compare_id).resolve()
        if self.root.resolve() not in path.parents:
            raise ValueError("Comparison path escapes store root")
        return path

    def save(self, comparison: Comparison) -> Path:
        data = redact_obj(comparison.to_dict())
        comparison = Comparison.from_dict(data)
        compare_dir = self._compare_dir(comparison.compare_id)
        compare_dir.mkdir(parents=True, exist_ok=True)
        atomic_write_bytes(
            compare_dir / "compare.json",
            json.dumps(data, indent=2, sort_keys=True).encode("utf-8"))
        atomic_write_bytes(compare_dir / "report_compare.pdf",
                           comparison_pdf_bytes(comparison))
        return compare_dir

    def load(self, compare_id: str) -> Comparison:
        path = self._compare_dir(compare_id) / "compare.json"
        if not path.exists():
            raise FileNotFoundError(f"No such comparison: {compare_id}")
        return Comparison.from_dict(
            json.loads(path.read_text(encoding="utf-8")))

    def exists(self, compare_id: str) -> bool:
        try:
            return (self._compare_dir(compare_id) / "compare.json").exists()
        except ValueError:
            return False

    def report_path(self, compare_id: str) -> Path:
        path = self._compare_dir(compare_id) / "report_compare.pdf"
        if not path.exists():
            comparison = self.load(compare_id)  # regenerate on demand
            atomic_write_bytes(path, comparison_pdf_bytes(comparison))
        return path
