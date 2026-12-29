#!/usr/bin/env python3
"""Scan a real APK from the terminal:  python scripts/scan_apk.py app.apk

Prints per-engine FOUND counts and where the job + 4 PDF reports were
saved. JADX/Apktool run automatically when installed
(Kali: sudo apt install jadx apktool); otherwise those engines report
NOT_EVALUATED and the built-in DEX/manifest analysis still runs.
"""
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from amasa.apk_scan import analyze_apk_file          # noqa: E402
from amasa.models import ENGINES, ResultStatus  # noqa: E402
from amasa.storage import JobStore              # noqa: E402


def main() -> int:
    if len(sys.argv) != 2:
        print(__doc__)
        return 2
    apk = Path(sys.argv[1])
    if not apk.is_file():
        print(f"No such file: {apk}")
        return 2
    job = analyze_apk_file(apk, apk.name)  # streamed from disk, 200 MB cap
    store = JobStore(Path(__file__).resolve().parent.parent / "data" / "jobs")
    job_dir = store.save(job)
    print(f"Job {job.job_id}  {job.apk_name}  package={job.package or '?'}")
    for engine in ENGINES:
        counts = Counter(r.status.value for r in job.results_for(engine))
        print(f"  {engine:11s} {job.engine_versions.get(engine, '')}")
        print(f"              {dict(counts)}")
    found = sorted({r.rule_id for r in job.results
                    if r.status == ResultStatus.FOUND})
    print(f"Unique rules FOUND: {len(found)}")
    for rule_id in found:
        print(f"  {rule_id}")
    print(f"Reports: {job_dir / 'reports'}")
    print("Dashboard: python app.py  ->  "
          f"http://127.0.0.1:5000/jobs/{job.job_id}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
