"""Real-APK scanning pipeline (upload path).

Until now AMASA could only display the synthetic demo job or import
pre-normalized JSON — there was no way to scan a real APK from the UI.
This module closes that gap:

- The uploaded APK (a ZIP container) is validated and hashed.
- JADX / Apktool are invoked for real when their binaries are on PATH
  (typical on Kali: ``sudo apt install jadx apktool``). When a binary is
  missing, that engine's rules are reported NOT_EVALUATED with the
  reason — never NOT_FOUND, and never silently replaced by another
  engine's output (that would fake correlation agreement).
- The Androguard slot always runs a built-in DEX/manifest string
  analysis (printable ASCII + UTF-16LE strings from classes*.dex,
  AndroidManifest.xml and resources.arsc, plus text assets). If the
  ``androguard`` package is installed it is used to read the package
  name/permissions and is named as the engine version; otherwise the
  built-in extractor is named honestly in ``engine_versions``.

Findings from string analysis are indicators requiring analyst
verification, exactly like the other detectors.
"""
from __future__ import annotations

import hashlib
import io
import re
import shutil
import tempfile
import zipfile
from pathlib import Path

from .engines import run_external_engine, scan_artifact_tree
from .models import ENGINES, Job

MAX_APK_BYTES = 300 * 1024 * 1024          # upload cap
MAX_UNCOMPRESSED = 800 * 1024 * 1024       # zip-bomb guard
MAX_ENTRY_BYTES = 64 * 1024 * 1024
_TEXT_SUFFIXES = {".xml", ".txt", ".json", ".properties", ".html", ".js",
                  ".css", ".smali", ".java", ".kt"}
_ASCII_STR = re.compile(rb"[\x20-\x7e]{4,}")
_UTF16_STR = re.compile(rb"(?:[\x20-\x7e]\x00){4,}")
_PERMISSION = re.compile(r"android\.permission\.[A-Z_]+")
_PACKAGE = re.compile(r"^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)+$")


def extract_strings(data: bytes) -> list[str]:
    """Printable ASCII and UTF-16LE strings, de-duplicated, order kept."""
    seen: set[str] = set()
    out: list[str] = []
    for m in _ASCII_STR.finditer(data):
        s = m.group().decode("ascii", "ignore")
        if s not in seen:
            seen.add(s)
            out.append(s)
    for offset in (0, 1):  # UTF-16 strings may start at either alignment
        for m in _UTF16_STR.finditer(data[offset:]):
            s = m.group().decode("utf-16-le", "ignore")
            if s not in seen:
                seen.add(s)
                out.append(s)
    return out


def _strings_document(strings: list[str]) -> str:
    """One string per line, plus space-joined chunks so multi-token
    detector patterns (``Pattern.*token``) can still match across the
    string table of a DEX file."""
    lines = list(strings)
    for i in range(0, len(strings), 25):
        lines.append(" ".join(strings[i:i + 25]))
    return "\n".join(lines)


def _safe_members(zf: zipfile.ZipFile) -> list[zipfile.ZipInfo]:
    members, total = [], 0
    for info in zf.infolist():
        name = info.filename.replace("\\", "/")
        if name.startswith("/") or ".." in Path(name).parts:
            continue  # zip-slip guard: skip, never extract outside
        total += info.file_size
        if total > MAX_UNCOMPRESSED:
            raise ValueError("APK uncompressed size exceeds safety limit")
        members.append(info)
    return members


def _androguard_metadata(apk_bytes: bytes) -> dict:
    """Package/permissions via Androguard when installed; else {}."""
    try:
        from androguard.core.apk import APK  # type: ignore
    except Exception:
        return {}
    try:
        with tempfile.NamedTemporaryFile(suffix=".apk", delete=True) as tmp:
            tmp.write(apk_bytes)
            tmp.flush()
            apk = APK(tmp.name)
            return {"package": apk.get_package() or "",
                    "permissions": sorted(apk.get_permissions() or []),
                    "version_name": apk.get_androidversion_name() or ""}
    except Exception:
        return {}


def analyze_apk(apk_bytes: bytes, apk_name: str) -> Job:
    """Scan a real APK and return a completed Job with all 3 engines."""
    if not apk_bytes:
        raise ValueError("Empty file uploaded")
    if len(apk_bytes) > MAX_APK_BYTES:
        raise ValueError("APK larger than 300 MB upload limit")
    if not zipfile.is_zipfile(io.BytesIO(apk_bytes)):
        raise ValueError("Not a valid APK/ZIP file")
    sha256 = hashlib.sha256(apk_bytes).hexdigest()
    job_id = f"scan-{sha256[:12]}"
    safe_name = Path(apk_name or "uploaded.apk").name or "uploaded.apk"

    with tempfile.TemporaryDirectory(prefix="amasa-apk-") as tmp:
        work = Path(tmp)
        apk_path = work / safe_name
        apk_path.write_bytes(apk_bytes)

        # --- built-in DEX/manifest string tree (Androguard slot) ---
        strings_dir = work / "androguard_artifacts"
        strings_dir.mkdir()
        manifest_strings: list[str] = []
        dex_count = 0
        with zipfile.ZipFile(io.BytesIO(apk_bytes)) as zf:
            members = _safe_members(zf)
            names = [m.filename for m in members]
            if "AndroidManifest.xml" not in names and not any(
                    n.endswith(".dex") for n in names):
                raise ValueError(
                    "ZIP is not an Android APK (no AndroidManifest.xml "
                    "or classes.dex found)")
            for info in members:
                if info.file_size > MAX_ENTRY_BYTES or info.is_dir():
                    continue
                name = info.filename.replace("\\", "/")
                base = Path(name).name
                try:
                    data = zf.read(info)
                except Exception:
                    continue
                if base.endswith(".dex") or base in (
                        "AndroidManifest.xml", "resources.arsc"):
                    strings = extract_strings(data)
                    if base == "AndroidManifest.xml":
                        manifest_strings = strings
                    if base.endswith(".dex"):
                        dex_count += 1
                    (strings_dir / f"{base}.strings.txt").write_text(
                        _strings_document(strings), encoding="utf-8")
                elif Path(name).suffix.lower() in _TEXT_SUFFIXES and (
                        name.startswith(("assets/", "res/", "META-INF/"))):
                    text = data.decode("utf-8", "ignore")
                    # Binary XML under res/ yields garbage as text; its
                    # strings are still useful, so keep extracted strings.
                    if "\x00" in text[:200]:
                        text = _strings_document(extract_strings(data))
                    out = strings_dir / (name.replace("/", "__") + ".txt")
                    out.write_text(text, encoding="utf-8")

        meta = _androguard_metadata(apk_bytes)
        permissions = meta.get("permissions") or sorted(
            set(_PERMISSION.findall(" ".join(manifest_strings))))
        package = meta.get("package") or next(
            (s for s in manifest_strings
             if _PACKAGE.match(s) and not s.startswith("android.")), "")
        andro_version = ("androguard (installed) + built-in DEX strings"
                         if meta else
                         "built-in DEX/manifest string analysis "
                         "(androguard package not installed)")

        results, coverage, versions, durations, raw = [], {}, {}, {}, {}
        for engine in ENGINES:
            if engine == "androguard":
                res, cov = scan_artifact_tree(
                    engine, strings_dir, job_id=job_id, apk_sha256=sha256,
                    engine_version=andro_version,
                    raw_output_ref="dex/manifest string extraction")
                versions[engine] = andro_version
            else:
                out_dir = work / f"{engine}_artifacts"
                run = run_external_engine(engine, apk_path, out_dir)
                raw[engine] = run
                durations[engine] = run.get("duration_seconds")
                if run["status"] in ("completed", "completed_partial"):
                    version = shutil.which(engine) or engine
                    res, cov = scan_artifact_tree(
                        engine, out_dir, job_id=job_id, apk_sha256=sha256,
                        engine_version=f"{engine} binary ({version})",
                        raw_output_ref=run.get("stdout_tail", "")[-500:])
                    versions[engine] = f"{engine} binary"
                else:
                    # Missing/failed engine: NOT_EVALUATED via empty tree,
                    # with the real reason preserved. Never NOT_FOUND.
                    empty = work / f"{engine}_unavailable"
                    empty.mkdir(exist_ok=True)
                    res, cov = scan_artifact_tree(
                        engine, empty, job_id=job_id, apk_sha256=sha256,
                        engine_version=f"{engine} unavailable",
                        raw_output_ref=run.get("detail", run["status"]))
                    reason = (f"{engine} not available on this machine "
                              f"({run.get('detail', run['status'])}). "
                              f"Install it (Kali: sudo apt install {engine}) "
                              "and re-upload to evaluate this engine.")
                    for r in res:
                        if r.error:
                            r.error = reason
                    versions[engine] = f"{engine} unavailable"
            results.extend(res)
            coverage[engine] = cov
            if durations.get(engine) is None and res:
                durations[engine] = res[0].duration_seconds

    return Job(
        job_id=job_id, apk_name=safe_name, apk_sha256=sha256,
        package=package, apk_size_mb=round(len(apk_bytes) / 1e6, 2),
        synthetic=False, engine_versions=versions,
        engine_durations=durations, artifact_coverage=coverage,
        results=results,
        raw_outputs={**raw, "permissions": permissions,
                     "dex_files": dex_count,
                     "manifest_strings": len(manifest_strings)})
