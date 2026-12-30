"""Cloud scan: run AMASA on GitHub Actions so the local PC stays free.

The user drags/drops the APK on the Cloud Scan page (same staged
upload UI as local scan). The APK is uploaded to GitHub as a
TEMPORARY release asset, the workflow downloads it from that asset
URL and scans it on a GitHub-hosted runner (4 CPU / 16 GB RAM,
parallel extraction), and the job JSON + PDF reports come back as a
workflow artifact which this module downloads and imports into the
local JobStore. The temporary release + tag are deleted after the
result is imported (or the run fails).

Privacy: the repository is public, so the temporary release asset,
workflow inputs and run logs are visible to anyone while the scan
runs. Only send test / open-source / intentionally-vulnerable APKs,
never a private or proprietary APK.

Auth: a fine-grained GitHub token with Actions read/write AND
Contents read/write (temporary release asset) on the repo, supplied
ONLY via the AMASA_GITHUB_TOKEN environment variable. Never
hardcode it, never commit it.
"""
from __future__ import annotations

import http.client
import io
import json
import os
import secrets
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from pathlib import Path

from .models import Job

DEFAULT_REPO = "sundas120/AMASA"
WORKFLOW_FILE = "cloud-scan.yml"
ARTIFACT_NAME = "amasa-cloud-result"
# Import limits: a result artifact is job.json + 4 PDFs, nothing else.
# Caps stop zip bombs / oversized artifacts exhausting local RAM/disk.
MAX_RESULT_ZIP_BYTES = 100 * 1024 * 1024
MAX_RESULT_ENTRIES = 20
MAX_RESULT_ENTRY_BYTES = 50 * 1024 * 1024
MAX_RESULT_TOTAL_BYTES = 100 * 1024 * 1024
MAX_JOB_JSON_BYTES = 20 * 1024 * 1024
ALLOWED_REPORT_PDFS = frozenset({
    "report_jadx.pdf", "report_apktool.pdf",
    "report_androguard.pdf", "report_correlation.pdf"})


class CloudScanError(RuntimeError):
    pass


def github_token() -> str:
    return os.environ.get("AMASA_GITHUB_TOKEN", "").strip()


def github_repo() -> str:
    return os.environ.get("AMASA_GITHUB_REPO", DEFAULT_REPO).strip() or DEFAULT_REPO


def cloud_configured() -> bool:
    return bool(github_token())


def _api(method: str, path: str, body: dict | None = None,
         accept: str = "application/vnd.github+json") -> tuple[int, bytes]:
    token = github_token()
    if not token:
        raise CloudScanError(
            "AMASA_GITHUB_TOKEN set nahi hai. GitHub par fine-grained "
            "token banao (Repository access: Only select repositories "
            "-> AMASA, Actions: Read and write, Contents: Read and "
            "write), phir PowerShell mein: "
            "$env:AMASA_GITHUB_TOKEN='...' set karke python app.py "
            "chalao. Token chat mein mat bhejna.")
    url = f"https://api.github.com{path}"
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, method=method, headers={
        "Authorization": f"Bearer {token}",
        "Accept": accept,
        "X-GitHub-Api-Version": "2022-11-28",
        "Content-Type": "application/json",
        "User-Agent": "AMASA-cloud-scan",
    })
    try:
        with urllib.request.urlopen(req, timeout=60) as resp:
            return resp.status, resp.read()
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", "replace")[:300]
        # GitHub names the exact missing permission in this header;
        # surface it instead of making the user guess.
        accepted = ""
        if exc.headers is not None:
            accepted = exc.headers.get(
                "X-Accepted-GitHub-Permissions", "") or ""
        raise CloudScanError(
            _permission_hint(exc.code, path, detail, accepted)) from exc
    except urllib.error.URLError as exc:
        raise CloudScanError(f"GitHub tak nahi pohanch saka: {exc.reason}") from exc


def _permission_hint(code: int, path: str, detail: str,
                     accepted: str = "") -> str:
    """Clear Roman Urdu error for the common token-permission traps.

    Editing a fine-grained token's permissions does NOT change its
    value, so the fix is: edit the SAME token whose value is set in
    AMASA_GITHUB_TOKEN, set BOTH permissions plus repository access,
    save, and simply retry -- no new token, no PowerShell re-set, no
    server restart. (Telling the user a new token would appear sent
    them creating fresh one-permission tokens in a loop, 2026-12-29.)
    """
    if code in (401, 403, 404):
        step = ("APK upload (Contents permission)" if "/releases" in path
                else "scan start (Actions permission)")
        exact = (f" GitHub ne exact permission batayi hai: {accepted}."
                 if accepted else "")
        return (
            f"GitHub ne {step} reject kar diya (HTTP {code}).{exact} "
            "Naya token MAT banao -- jis token ki value PowerShell mein "
            "set hai, GitHub par usi token ko kholo (Settings -> "
            "Developer settings -> Fine-grained tokens) aur aik hi dafa "
            "ye teeno set karke Save karo: (1) Repository access: Only "
            "select repositories -> AMASA, (2) Actions: Read and write, "
            "(3) Contents: Read and write. Token ki value nahi badalti, "
            "is liye PowerShell mein dobara set karne aur server restart "
            "karne ki zaroorat nahi -- Save ke baad bas Cloud Scan "
            f"dobara dabao. (GitHub: {detail})")
    return f"GitHub API {path} -> HTTP {code}: {detail}"


def validate_apk_url(apk_url: str) -> str:
    apk_url = (apk_url or "").strip()
    if not apk_url.startswith("https://"):
        raise CloudScanError(
            "APK ka direct HTTPS link do (masalan GitHub Release asset ka "
            "link). http:// ya local file cloud par nahi chalegi.")
    return apk_url


def start_cloud_scan(apk_url: str, apk_name: str = "") -> dict:
    """Dispatch the workflow; returns the created run (found by polling
    the runs list, because the dispatch endpoint returns no run id)."""
    apk_url = validate_apk_url(apk_url)
    repo = github_repo()
    before = _latest_run_id(repo)
    _api("POST",
         f"/repos/{repo}/actions/workflows/{WORKFLOW_FILE}/dispatches",
         {"ref": "main",
          "inputs": {"apk_url": apk_url,
                     "apk_name": apk_name.strip() or "cloud.apk"}})
    for _ in range(30):
        time.sleep(2)
        run = _newest_run(repo, after_id=before)
        if run:
            return run
    raise CloudScanError(
        "Workflow dispatch ho gaya lekin run nazar nahi aaya. GitHub "
        f"Actions tab check karo: https://github.com/{repo}/actions")


def _latest_run_id(repo: str) -> int:
    # Do NOT swallow errors here. Returning 0 on failure made
    # _newest_run(after_id=0) match the newest PRE-EXISTING run if the
    # just-dispatched run had not appeared in the list yet, so the
    # user could be shown a previous scan's status/result. Failing
    # before dispatch is honest; the caller deletes the temp APK.
    _, raw = _api(
        "GET",
        f"/repos/{repo}/actions/workflows/{WORKFLOW_FILE}/runs"
        "?per_page=1")
    runs = json.loads(raw).get("workflow_runs", [])
    return int(runs[0]["id"]) if runs else 0


def _newest_run(repo: str, after_id: int = 0) -> dict | None:
    _, raw = _api(
        "GET",
        f"/repos/{repo}/actions/workflows/{WORKFLOW_FILE}/runs"
        "?per_page=5&event=workflow_dispatch")
    for run in json.loads(raw).get("workflow_runs", []):
        if int(run["id"]) > after_id:
            return _run_summary(run)
    return None


def _run_summary(run: dict) -> dict:
    return {
        "run_id": int(run["id"]),
        "status": run.get("status"),          # queued|in_progress|completed
        "conclusion": run.get("conclusion"),  # success|failure|...
        "html_url": run.get("html_url"),
        "created_at": run.get("created_at"),
    }


def cloud_scan_status(run_id: int) -> dict:
    repo = github_repo()
    _, raw = _api("GET", f"/repos/{repo}/actions/runs/{int(run_id)}")
    return _run_summary(json.loads(raw))


def import_cloud_result(run_id: int, store) -> Job:
    """Download the result artifact and import job + PDFs locally."""
    repo = github_repo()
    _, raw = _api("GET", f"/repos/{repo}/actions/runs/{int(run_id)}/artifacts")
    try:
        artifacts = json.loads(raw).get("artifacts", [])
    except (ValueError, AttributeError) as exc:
        raise CloudScanError("GitHub artifact list samajh nahi aayi.") from exc
    if not isinstance(artifacts, list):
        artifacts = []
    match = [a for a in artifacts if isinstance(a, dict)
             and a.get("name") == ARTIFACT_NAME
             and not a.get("expired")
             and isinstance(a.get("archive_download_url"), str)]
    if not match:
        raise CloudScanError(
            "Result artifact nahi mila — run fail hua hoga ya artifact "
            "expire ho gaya (1 din). GitHub Actions par run khol kar "
            "log dekho.")
    # The download endpoint redirects to a signed URL; urllib follows it
    # but would resend the Authorization header to the storage host,
    # which rejects it. Strip auth on redirect via a custom handler.
    _, blob = _download_artifact(match[0]["archive_download_url"])
    return import_result_zip(blob, store)


class _StripAuthRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        new = super().redirect_request(req, fp, code, msg, headers, newurl)
        if new is not None:
            new.remove_header("Authorization")
        return new


def _download_artifact(url: str) -> tuple[int, bytes]:
    req = urllib.request.Request(url, headers={
        "Authorization": f"Bearer {github_token()}",
        "Accept": "application/vnd.github+json",
        "User-Agent": "AMASA-cloud-scan",
    })
    opener = urllib.request.build_opener(_StripAuthRedirect)
    try:
        with opener.open(req, timeout=300) as resp:
            blob = resp.read(MAX_RESULT_ZIP_BYTES + 1)
            if len(blob) > MAX_RESULT_ZIP_BYTES:
                raise CloudScanError(
                    "Result artifact bohat bara hai "
                    f"(>{MAX_RESULT_ZIP_BYTES // (1024 * 1024)} MB) — "
                    "import rok diya gaya.")
            return resp.status, blob
    except urllib.error.HTTPError as exc:
        raise CloudScanError(
            f"Artifact download fail: HTTP {exc.code}") from exc


def _read_zip_entry(archive, info, limit: int) -> bytes:
    """Read one entry with a hard size cap (declared + actual)."""
    if info.file_size > limit:
        raise CloudScanError(
            f"Result artifact entry bohat bari hai: {info.filename}")
    with archive.open(info) as handle:
        data = handle.read(limit + 1)
    if len(data) > limit:
        raise CloudScanError(
            f"Result artifact entry bohat bari hai: {info.filename}")
    return data


def import_result_zip(blob: bytes, store) -> Job:
    """Import a cloud-result zip (job.json + whitelisted PDFs).

    Size/entry limits + PDF whitelist: only the four generated report
    PDFs are copied (by basename), everything else is ignored, and
    oversized/zip-bomb artifacts are rejected before extraction.
    """
    if not isinstance(blob, (bytes, bytearray)) or \
            len(blob) > MAX_RESULT_ZIP_BYTES:
        raise CloudScanError(
            "Result artifact bohat bara hai "
            f"(>{MAX_RESULT_ZIP_BYTES // (1024 * 1024)} MB) — "
            "import rok diya gaya.")
    try:
        archive = zipfile.ZipFile(io.BytesIO(bytes(blob)))
    except zipfile.BadZipFile as exc:
        raise CloudScanError("Result artifact corrupt hai.") from exc
    infos = [i for i in archive.infolist() if not i.is_dir()]
    if len(infos) > MAX_RESULT_ENTRIES:
        raise CloudScanError(
            f"Result artifact mein bohat zyada files hain "
            f"({len(infos)} > {MAX_RESULT_ENTRIES}) — import rok diya.")
    total = sum(i.file_size for i in infos)
    if total > MAX_RESULT_TOTAL_BYTES or any(
            i.file_size > MAX_RESULT_ENTRY_BYTES for i in infos):
        raise CloudScanError(
            "Result artifact uncompressed size limit se bara hai — "
            "import rok diya gaya (zip bomb protection).")
    job_info = next((i for i in infos
                     if Path(i.filename).name == "job.json"), None)
    if job_info is None:
        raise CloudScanError("Artifact mein job.json nahi mila.")
    try:
        payload = json.loads(
            _read_zip_entry(archive, job_info,
                            MAX_JOB_JSON_BYTES).decode("utf-8"))
        job = Job.from_dict(payload)
    except CloudScanError:
        raise
    except Exception as exc:
        raise CloudScanError(
            f"Artifact ka job.json valid nahi hai: {exc}") from exc
    job_dir = store.save(job, generate_reports=False)
    reports_dir = job_dir / "reports"
    reports_dir.mkdir(parents=True, exist_ok=True)
    copied = 0
    seen: set[str] = set()
    for info in infos:
        name = Path(info.filename).name  # basename only: no traversal
        if name not in ALLOWED_REPORT_PDFS or name in seen:
            continue
        seen.add(name)
        (reports_dir / name).write_bytes(
            _read_zip_entry(archive, info, MAX_RESULT_ENTRY_BYTES))
        copied += 1
    if copied == 0:
        store.save(job)  # regenerate PDFs locally from the job record
    return job


def upload_temp_apk(apk_path: Path, apk_name: str) -> dict:
    """Upload the APK as a temporary GitHub release asset.

    Returns {release_id, tag, asset_url}. The caller MUST delete it
    with delete_temp_apk() after the scan finishes. Needs token
    Contents: Read and write in addition to Actions.
    """
    repo = github_repo()
    safe_name = Path(apk_name or "cloud.apk").name or "cloud.apk"
    if not safe_name.lower().endswith(".apk"):
        safe_name += ".apk"
    tag = f"amasa-cloud-{int(time.time())}-{secrets.token_hex(4)}"
    _, raw = _api("POST", f"/repos/{repo}/releases", {
        "tag_name": tag,
        "name": f"AMASA Cloud Scan temp ({safe_name})",
        "body": "Temporary APK for one AMASA cloud scan. "
                "Auto-deleted after the scan.",
        "draft": False,
        "prerelease": True,
    })
    release = json.loads(raw)
    release_id = int(release["id"])
    try:
        asset_url = _upload_release_asset(
            repo, release_id, apk_path, safe_name)
    except BaseException:
        delete_temp_apk(release_id, tag)
        raise
    return {"release_id": release_id, "tag": tag,
            "asset_url": asset_url, "apk_name": safe_name}


def _upload_release_asset(repo: str, release_id: int, apk_path: Path,
                          safe_name: str) -> str:
    """Stream the APK to uploads.github.com (never whole file in RAM)."""
    token = github_token()
    size = apk_path.stat().st_size
    query = urllib.parse.urlencode({"name": safe_name})
    path = f"/repos/{repo}/releases/{release_id}/assets?{query}"
    conn = http.client.HTTPSConnection("uploads.github.com", timeout=900)
    try:
        conn.putrequest("POST", path)
        conn.putheader("Authorization", f"Bearer {token}")
        conn.putheader("Accept", "application/vnd.github+json")
        conn.putheader("X-GitHub-Api-Version", "2022-11-28")
        conn.putheader("User-Agent", "AMASA-cloud-scan")
        conn.putheader("Content-Type",
                       "application/vnd.android.package-archive")
        conn.putheader("Content-Length", str(size))
        conn.endheaders()
        with open(apk_path, "rb") as handle:
            while True:
                chunk = handle.read(1024 * 1024)
                if not chunk:
                    break
                conn.send(chunk)
        resp = conn.getresponse()
        body = resp.read()
    except OSError as exc:
        raise CloudScanError(
            f"APK GitHub par upload nahi ho saka: {exc}") from exc
    finally:
        conn.close()
    if resp.status not in (200, 201):
        detail = body.decode("utf-8", "replace")[:300]
        raise CloudScanError(
            _permission_hint(resp.status, "/releases/assets", detail))
    asset = json.loads(body)
    url = asset.get("browser_download_url")
    if not url:
        raise CloudScanError("GitHub asset URL nahi mila.")
    return url


def delete_temp_apk(release_id: int | None, tag: str | None) -> None:
    """Best-effort delete of the temporary release + its tag."""
    repo = github_repo()
    try:
        release_id = int(release_id) if release_id else None
    except (TypeError, ValueError):
        release_id = None
    if release_id:
        try:
            _api("DELETE", f"/repos/{repo}/releases/{release_id}")
        except CloudScanError:
            pass
    if tag and isinstance(tag, str):
        try:
            _api("DELETE",
                 f"/repos/{repo}/git/refs/tags/"
                 f"{urllib.parse.quote(tag, safe='')}")
        except CloudScanError:
            pass


def start_cloud_scan_upload(apk_path: Path, apk_name: str) -> dict:
    """Drag/drop flow: temp-upload the APK, dispatch, return run info.

    The returned dict carries release_id/tag so the caller can delete
    the temporary asset after import/failure.
    """
    temp = upload_temp_apk(apk_path, apk_name)
    try:
        run = start_cloud_scan(temp["asset_url"], temp["apk_name"])
    except BaseException:
        delete_temp_apk(temp["release_id"], temp["tag"])
        raise
    run.update({"release_id": temp["release_id"], "tag": temp["tag"],
                "apk_name": temp["apk_name"]})
    return run
