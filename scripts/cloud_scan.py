#!/usr/bin/env python3
"""Cloud scan runner (GitHub Actions): scan an APK, pack the result.

Usage: python scripts/cloud_scan.py <apk_path> [apk_name] [out_dir]

Writes <out_dir>/job.json and <out_dir>/reports/*.pdf — exactly what
amasa.cloud_scan.import_result_zip expects back on the user's PC.
Extraction is parallel here: the runner has 16 GB RAM, unlike the
user's PC or the small Railway container.
"""
import os
import shutil
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))


def configure_cloud_env(cpu_count: int | None = None) -> dict:
    """Use every runner processor (owner request 2026-12-29: GitHub
    ke 4 processors bhi use hon, sirf RAM nahi).

    JADX threads = nproc (all 4 on a standard GitHub runner),
    Apktool jobs = nproc//2 alongside it, engines parallel. The
    workflow also exports these from `nproc`; setdefault here means
    a manual run of this script gets the same behaviour, and an
    explicit env value still wins.
    """
    cpus = cpu_count or os.cpu_count() or 1
    os.environ.setdefault("AMASA_EXTRACTION", "parallel")
    os.environ.setdefault("AMASA_JADX_THREADS", str(cpus))
    os.environ.setdefault("AMASA_APKTOOL_JOBS", str(max(1, cpus // 2)))
    return {"cpus": cpus,
            "jadx_threads": os.environ["AMASA_JADX_THREADS"],
            "apktool_jobs": os.environ["AMASA_APKTOOL_JOBS"],
            "extraction": os.environ["AMASA_EXTRACTION"]}


configure_cloud_env()

from amasa.apk_scan import analyze_apk_file          # noqa: E402
from amasa.models import ENGINES, ResultStatus       # noqa: E402
from amasa.storage import JobStore                   # noqa: E402


def main() -> int:
    if len(sys.argv) < 2:
        print(__doc__)
        return 2
    apk = Path(sys.argv[1])
    apk_name = sys.argv[2] if len(sys.argv) > 2 else apk.name
    out_dir = Path(sys.argv[3] if len(sys.argv) > 3 else "cloud_result")
    if not apk.is_file():
        print(f"No such file: {apk}")
        return 2
    cloud = configure_cloud_env()
    print(f"Cloud scan: {cloud['cpus']} processors, JADX "
          f"{cloud['jadx_threads']} threads, Apktool "
          f"{cloud['apktool_jobs']} jobs, extraction "
          f"{cloud['extraction']} (GitHub runner RAM + CPUs)")
    job = analyze_apk_file(apk, apk_name)
    store = JobStore(out_dir / "_store")
    job_dir = store.save(job)
    out_dir.mkdir(parents=True, exist_ok=True)
    shutil.copy2(job_dir / "job.json", out_dir / "job.json")
    reports_out = out_dir / "reports"
    if reports_out.exists():
        shutil.rmtree(reports_out)
    shutil.copytree(job_dir / "reports", reports_out)
    shutil.rmtree(out_dir / "_store", ignore_errors=True)
    print(f"Job {job.job_id}  {job.apk_name}  package={job.package or '?'}")
    for engine in ENGINES:
        counts = Counter(r.status.value for r in job.results_for(engine))
        print(f"  {engine:11s} {dict(counts)}")
    found = {r.rule_id for r in job.results
             if r.status == ResultStatus.FOUND}
    print(f"Unique rules FOUND: {len(found)}")
    print(f"Result packed in {out_dir}/ (job.json + reports/)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
