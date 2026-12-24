"""Filesystem job store with strict job isolation."""
from __future__ import annotations

import json
import os
from pathlib import Path

from .models import Job, validate_job_id
from .reports import REPORT_FILES, generate_all_reports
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
        # Risk Engine runs before correlation and report generation.
        job.raw_outputs["risk_engine"] = compute_risk(job)
        job_dir = self._job_dir(job.job_id)
        job_dir.mkdir(parents=True, exist_ok=True)
        tmp = job_dir / "job.json.tmp"
        tmp.write_text(json.dumps(job.to_dict(), indent=2, sort_keys=True),
                       encoding="utf-8")
        os.replace(tmp, job_dir / "job.json")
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
