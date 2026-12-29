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

import contextlib
import hashlib
import logging
import os
import re
import shutil
import stat
import struct
import tempfile
import time
import zipfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from .engines import run_external_engine, scan_artifact_tree
from .models import ENGINES, Job

MAX_APK_BYTES = 200 * 1024 * 1024          # per-APK upload cap (200 MB)


class ApkTooLargeError(ValueError):
    """Upload exceeds the 200 MB cap; web layer maps this to HTTP 413."""
MAX_UNCOMPRESSED = 800 * 1024 * 1024       # zip-bomb guard
MAX_ENTRY_BYTES = 64 * 1024 * 1024


def _long_path(path: Path) -> str:
    """Windows extended-length path so deep smali trees can be deleted."""
    text = str(path)
    if os.name == "nt" and len(text) > 240 and not text.startswith("\\\\?\\"):
        return "\\\\?\\" + os.path.abspath(text)
    return text


def cleanup_tree(path: str | Path, retries: int = 5) -> bool:
    """Best-effort temp-tree deletion. NEVER raises.

    A completed scan must not be lost because Windows could not delete
    the extraction tree (WinError 145 directory-not-empty on
    apktool_artifacts\\smali_classes12 after a 759s scan, 2026-12-29:
    Java/antivirus still held files). Retries with chmod, then gives
    up quietly; leftover trees are swept on the next scan.
    """
    target = Path(path)
    for attempt in range(retries):
        if not target.exists():
            return True
        def _onexc(func, p, exc_info):  # py3.12+ rmtree onexc
            try:
                os.chmod(p, stat.S_IWRITE | stat.S_IREAD)
                func(p)
            except Exception:
                pass
        try:
            try:
                shutil.rmtree(_long_path(target), onexc=_onexc)
            except TypeError:  # older Python: onerror signature
                shutil.rmtree(_long_path(target),
                              onerror=lambda f, p, e: _onexc(f, p, e))
        except Exception:
            pass
        if not target.exists():
            return True
        time.sleep(0.4 * (attempt + 1))
    logging.warning("AMASA temp cleanup left %s behind; will sweep later",
                    target)
    return False


def _sweep_leftover_work_dirs(parent: Path | None) -> None:
    """Delete stale scan temp trees from earlier crashed cleanups."""
    if parent is None:
        return
    try:
        cutoff = time.time() - 3600
        for child in Path(parent).glob("amasa-*"):
            try:
                if child.is_dir() and child.stat().st_mtime < cutoff:
                    cleanup_tree(child, retries=2)
            except OSError:
                continue
    except OSError:
        pass


@contextlib.contextmanager
def _scan_work_dir(parent: Path | None):
    if parent is not None:
        Path(parent).mkdir(parents=True, exist_ok=True)
        _sweep_leftover_work_dirs(Path(parent))
    work = Path(tempfile.mkdtemp(prefix="amasa-", dir=parent))
    try:
        yield work
    finally:
        cleanup_tree(work)  # swallowed: cleanup never fails a scan
_TEXT_SUFFIXES = {".xml", ".txt", ".json", ".properties", ".html", ".js",
                  ".css", ".smali", ".java", ".kt"}
_ASCII_STR = re.compile(rb"[\x20-\x7e]{4,}")
_UTF16_STR = re.compile(rb"(?:[\x20-\x7e]\x00){4,}")
_PERMISSION = re.compile(r"android\.permission\.[A-Z_]+")
_PACKAGE = re.compile(r"^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)+$")

# --- Adaptive extraction (parallel vs sequential) --------------------------
# JADX and Apktool are both JVMs. They run in PARALLEL by default so a
# local Windows/Kali PC finishes faster (owner request 2026-12-29: "mujha
# parallel ma do ma apna pc ma set karon ga"). The one automatic exception
# is Railway, where parallel JVMs OOM-killed the small container (verified
# 2026-12-28): there auto mode stays sequential. Heap caps are sized from
# the memory actually available (container cgroup first, then the OS).
# Override any time with AMASA_EXTRACTION=parallel|sequential|auto.
_PARALLEL_MIN_AVAILABLE = 3 * 1024 * 1024 * 1024  # 3 GiB free


def available_memory_bytes() -> int | None:
    """Bytes of memory available to this process, or None if unknown.

    Container limits win over host numbers: a big host behind a small
    cgroup (Railway) must not trick auto mode into parallel JVMs.
    """
    # cgroup v2
    for limit_path, current_path in (
            ("/sys/fs/cgroup/memory.max", "/sys/fs/cgroup/memory.current"),
            ("/sys/fs/cgroup/memory/memory.limit_in_bytes",
             "/sys/fs/cgroup/memory/memory.usage_in_bytes")):
        try:
            limit_raw = Path(limit_path).read_text().strip()
            if limit_raw == "max":
                continue
            limit = int(limit_raw)
            if limit <= 0 or limit > 1 << 62:  # effectively unlimited
                continue
            current = int(Path(current_path).read_text().strip())
            return max(0, limit - current)
        except (OSError, ValueError):
            continue
    # Linux host
    try:
        for line in Path("/proc/meminfo").read_text().splitlines():
            if line.startswith("MemAvailable:"):
                return int(line.split()[1]) * 1024
    except (OSError, ValueError, IndexError):
        pass
    # Windows
    if os.name == "nt":
        try:
            import ctypes

            class _MemoryStatus(ctypes.Structure):
                _fields_ = [("dwLength", ctypes.c_ulong),
                            ("dwMemoryLoad", ctypes.c_ulong),
                            ("ullTotalPhys", ctypes.c_ulonglong),
                            ("ullAvailPhys", ctypes.c_ulonglong),
                            ("ullTotalPageFile", ctypes.c_ulonglong),
                            ("ullAvailPageFile", ctypes.c_ulonglong),
                            ("ullTotalVirtual", ctypes.c_ulonglong),
                            ("ullAvailVirtual", ctypes.c_ulonglong),
                            ("ullAvailExtendedVirtual", ctypes.c_ulonglong)]

            status = _MemoryStatus()
            status.dwLength = ctypes.sizeof(_MemoryStatus)
            if ctypes.windll.kernel32.GlobalMemoryStatusEx(
                    ctypes.byref(status)):
                return int(status.ullAvailPhys)
        except Exception:
            pass
    # POSIX fallback (macOS etc.): free+inactive pages if exposed.
    try:
        page = os.sysconf("SC_PAGE_SIZE")
        free_pages = os.sysconf("SC_AVPHYS_PAGES")
        if page > 0 and free_pages > 0:
            return int(page) * int(free_pages)
    except (ValueError, OSError, AttributeError):
        pass
    return None


def total_memory_bytes() -> int | None:
    """Total RAM (or container limit), for heap sizing on a known PC."""
    for limit_path in ("/sys/fs/cgroup/memory.max",
                       "/sys/fs/cgroup/memory/memory.limit_in_bytes"):
        try:
            raw = Path(limit_path).read_text().strip()
            if raw != "max":
                limit = int(raw)
                if 0 < limit <= 1 << 62:
                    return limit
        except (OSError, ValueError):
            continue
    try:
        for line in Path("/proc/meminfo").read_text().splitlines():
            if line.startswith("MemTotal:"):
                return int(line.split()[1]) * 1024
    except (OSError, ValueError, IndexError):
        pass
    if os.name == "nt":
        try:
            import ctypes

            class _MemoryStatus(ctypes.Structure):
                _fields_ = [("dwLength", ctypes.c_ulong),
                            ("dwMemoryLoad", ctypes.c_ulong),
                            ("ullTotalPhys", ctypes.c_ulonglong),
                            ("ullAvailPhys", ctypes.c_ulonglong),
                            ("ullTotalPageFile", ctypes.c_ulonglong),
                            ("ullAvailPageFile", ctypes.c_ulonglong),
                            ("ullTotalVirtual", ctypes.c_ulonglong),
                            ("ullAvailVirtual", ctypes.c_ulonglong),
                            ("ullAvailExtendedVirtual", ctypes.c_ulonglong)]

            status = _MemoryStatus()
            status.dwLength = ctypes.sizeof(_MemoryStatus)
            if ctypes.windll.kernel32.GlobalMemoryStatusEx(
                    ctypes.byref(status)):
                return int(status.ullTotalPhys)
        except Exception:
            pass
    try:
        page = os.sysconf("SC_PAGE_SIZE")
        pages = os.sysconf("SC_PHYS_PAGES")
        if page > 0 and pages > 0:
            return int(page) * int(pages)
    except (ValueError, OSError, AttributeError):
        pass
    return None


def extraction_plan(requested: str | None = None,
                    available_bytes: int | None = None,
                    total_bytes: int | None = None,
                    cpu_count: int | None = None,
                    environ: dict | None = None) -> dict:
    """Decide parallel vs sequential JADX+Apktool extraction.

    Default (auto) is parallel on a local PC; Railway auto-detects to
    sequential. Heap caps are sized from available RAM in both modes.
    """
    env = os.environ if environ is None else environ
    req = (requested or env.get("AMASA_EXTRACTION") or "auto").strip().lower()
    if req not in ("auto", "parallel", "sequential"):
        req = "auto"
    available = (available_memory_bytes() if available_bytes is None
                 else available_bytes)
    total = total_memory_bytes() if total_bytes is None else total_bytes
    # Heap sizing follows AVAILABLE RAM, not total (owner correction
    # 2026-12-29: "mera pc ma aur bhi process hain wo bhi ram la raha
    # to usi hissab sa manage kar na"). On an 8 GB PC with Chrome etc.
    # open only ~1907 MB was available, but heaps sized from total
    # (2176+1088 MB) exceeded it, both JVMs paged, and both timed out
    # at 240s. Parallel still runs for every APK; the heaps and JADX
    # threads shrink to fit what is actually free right now.
    cpus = cpu_count or os.cpu_count() or 1
    avail_mb = round(available / 1048576) if available else None
    total_mb_known = round(total / 1048576) if total else None
    # If available is unknown, assume half of total is free; if both
    # are unknown assume a modest 4 GB machine half free.
    sizing_mb = avail_mb or (total_mb_known // 2 if total_mb_known
                             else 2048)
    on_railway = any(k.startswith("RAILWAY_") for k in env)
    if req == "parallel":
        mode, reason = "parallel", "AMASA_EXTRACTION=parallel"
    elif req == "sequential":
        mode, reason = "sequential", "AMASA_EXTRACTION=sequential"
    elif on_railway:
        # Live safety only: parallel JVMs OOM-killed Railway before.
        mode, reason = "sequential", "Railway container (small RAM)"
    else:
        mode = "parallel"
        reason = (f"default parallel, {avail_mb} MB RAM available, "
                  f"{cpus} CPUs" if avail_mb else
                  "default parallel (local PC)")
    def _round64(mb: float) -> int:
        return max(256, int(mb // 64) * 64)

    def _env_heap(name: str) -> int | None:
        try:
            value = int(env.get(name) or 0)
            return value if value >= 128 else None
        except ValueError:
            return None

    # Reserve a slice of the available RAM for the OS and other
    # processes' fluctuations: 15% of available, clamped 256-768 MB.
    # What remains is split across ALL THREE engines (owner
    # correction 2026-12-29: "dono nahi teenon") -- JADX JVM,
    # Apktool JVM and the Androguard Python process.
    reserve_mb = int(min(768, max(256, sizing_mb * 0.15)))
    # JADX threads scale with available RAM as well as CPUs: more
    # threads than the heap can feed just thrash on a busy PC.
    if sizing_mb < 1536:
        ram_threads = 1
    elif sizing_mb < 3072:
        ram_threads = 2
    elif sizing_mb < 6144:
        ram_threads = 3
    else:
        ram_threads = 4
    # Three-engine split of available-minus-reserve with heap FLOORS.
    # GB WhatsApp 2026-12-29: available 2257 MB gave JADX 896 /
    # Apktool 448 and JADX produced zero files (OOM) while Apktool
    # OOM'd too -- a heap below the floor is not "slower", it is
    # dead. JADX gets 55% with a 1024 MB floor, Apktool 25% floor
    # 512, Androguard the rest (its caps shrink first).
    # Examples (available -> JADX+Apktool+Androguard):
    # 2257 MB -> 1056+512+320, 4 GB -> 1856+832+640,
    # 8 GB -> 4032+1792+1024, 32 GB -> capped 5440+2688+1024.
    budget_mb = max(896, sizing_mb - reserve_mb)
    jadx_mb = min(5440, max(1024, _round64(budget_mb * 0.55)))
    apktool_mb = min(2688, max(512, _round64(budget_mb * 0.25)))
    andro_mb_budget = min(1024, max(256, _round64(
        budget_mb - jadx_mb - apktool_mb)))
    # If floors overshoot a tiny budget, Androguard (capped Python)
    # shrinks first, then Apktool; JADX floor is last to give.
    if jadx_mb + apktool_mb + andro_mb_budget > budget_mb:
        andro_mb_budget = max(192, budget_mb - jadx_mb - apktool_mb)
    memory_budget = {"jadx": jadx_mb, "apktool": apktool_mb,
                     "androguard": andro_mb_budget}
    if mode == "parallel":
        jadx_threads = max(1, min(4, cpus - 1, ram_threads))
    else:
        jadx_threads = max(1, min(4, cpus, ram_threads + 1))
    # Explicit thread override wins (cloud scan sets this to nproc so
    # every GitHub runner processor is used, owner request
    # 2026-12-29: "4 processor bhi github ka use hon"). Without this
    # the plan silently capped JADX at cpus-1 in parallel mode and
    # AMASA_JADX_THREADS never took effect through analyze_apk.
    try:
        threads_override = int(env.get("AMASA_JADX_THREADS") or 0)
    except ValueError:
        threads_override = 0
    if threads_override >= 1:
        jadx_threads = min(64, threads_override)
    # Explicit per-engine overrides win over the RAM formula.
    for engine, var in (("jadx", "AMASA_JADX_HEAP_MB"),
                        ("apktool", "AMASA_APKTOOL_HEAP_MB"),
                        ("androguard", "AMASA_ANDROGUARD_BUDGET_MB")):
        override = _env_heap(var)
        if override:
            memory_budget[engine] = override
    heap = {"jadx": memory_budget["jadx"],
            "apktool": memory_budget["apktool"]}
    # Androguard runs in-process Python, so its budget becomes hard
    # caps on what it may hold: DEX string count, text-asset bytes,
    # and a subprocess metadata step with timeout (memory freed
    # before the JVMs start).
    andro_mb = memory_budget["androguard"]
    androguard_caps = {
        "max_strings": int(min(250_000, max(25_000, andro_mb * 250))),
        "text_bytes_cap": int(min(32 * 1024 * 1024,
                                  max(4 * 1024 * 1024,
                                      andro_mb * 1024 * 1024 // 16))),
        "metadata_timeout_seconds": int(min(120, max(30, andro_mb // 8))),
    }
    # Low available RAM warning (shown before scan + on dashboard):
    # exact numbers, close-apps suggestion, but parallel still runs
    # with the reduced heap -- owner insisted parallel for every APK.
    ram_warning = None
    if avail_mb is not None and avail_mb < 2560:
        total_txt = (f" of {total_mb_known} MB total"
                     if total_mb_known else "")
        ram_warning = (
            f"Low available RAM: {avail_mb} MB available{total_txt}. "
            "Other processes are using RAM — close Chrome/heavy apps "
            "for a faster scan. "
            f"{mode.capitalize()} extraction will still run with "
            f"reduced budgets for all three engines (JADX "
            f"{memory_budget['jadx']} MB + Apktool "
            f"{memory_budget['apktool']} MB + Androguard "
            f"{memory_budget['androguard']} MB, "
            f"{jadx_threads} JADX thread(s)).")
    return {"mode": mode, "requested": req, "reason": reason,
            "available_ram_mb": avail_mb,
            "total_ram_mb": total_mb_known,
            "sizing_basis": "available_ram",
            "reserve_mb": reserve_mb,
            "heap_budget_mb": int(budget_mb),
            "memory_budget_mb": memory_budget,
            "androguard_caps": androguard_caps,
            "ram_warning": ram_warning,
            "cpu_count": cpus,
            "heap_mb": heap, "jadx_threads": jadx_threads}


def scan_timeouts(apk_size_mb: float, environ: dict | None = None) -> dict:
    """Timeouts scale with APK size (164 MB GB WhatsApp cannot finish
    in the 240s that suits a 7 MB AndroGoat). Env overrides win."""
    env = os.environ if environ is None else environ
    engine = 240 + max(0.0, apk_size_mb - 50) * 1.5
    engine = int(min(480, max(240, engine)))
    total = int(min(1200, max(600, engine + 360)))
    if env.get("AMASA_ENGINE_TIMEOUT"):
        engine = int(float(env["AMASA_ENGINE_TIMEOUT"]))
    if env.get("AMASA_SCAN_TIMEOUT"):
        total = int(float(env["AMASA_SCAN_TIMEOUT"]))
    return {"engine_timeout_seconds": engine,
            "scan_timeout_seconds": total}


def extract_strings(data: bytes, max_strings: int = 250_000) -> list[str]:
    """Printable ASCII and UTF-16LE strings, de-duplicated, order kept.

    Capped: a 156 MB APK's DEX string table is huge and writing /
    regex-scanning all of it was a major large-APK bottleneck.
    """
    seen: set[str] = set()
    out: list[str] = []
    for m in _ASCII_STR.finditer(data):
        s = m.group().decode("ascii", "ignore")
        if s not in seen:
            seen.add(s)
            out.append(s)
            if len(out) >= max_strings:
                return out
    for offset in (0, 1):  # UTF-16 strings may start at either alignment
        for m in _UTF16_STR.finditer(data[offset:]):
            s = m.group().decode("utf-16-le", "ignore")
            if s not in seen:
                seen.add(s)
                out.append(s)
                if len(out) >= max_strings:
                    return out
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


def parse_binary_manifest(data: bytes) -> dict:
    """Parse binary AndroidManifest.xml (AXML) without external tools.

    Returns {"package": str, "permissions": [...], "components":
    {"Activities": n, "Services": n, "Receivers": n, "Providers": n}}
    or {} when the bytes are not parseable AXML. This replaces guessing
    the package from the first package-shaped string in the manifest
    string pool, which returned library packages such as
    ``androidx.startup`` for real apps (e.g. AndroGoat).
    """
    try:
        if len(data) < 8 or struct.unpack_from("<H", data, 0)[0] != 0x0003:
            return {}
        strings: list[str] = []
        package, permissions = "", []
        counts = {"activity": 0, "activity-alias": 0, "service": 0,
                  "receiver": 0, "provider": 0}
        off = 8  # skip ResXMLTree header
        while off + 8 <= len(data):
            typ, _hsize, size = struct.unpack_from("<HHI", data, off)
            if size < 8 or off + size > len(data):
                break
            chunk = data[off:off + size]
            if typ == 0x0001:  # ResStringPool
                count, _styles, flags, start, _soff = struct.unpack_from(
                    "<IIIII", chunk, 8)
                utf8 = bool(flags & 0x100)
                for i in range(count):
                    p = start + struct.unpack_from("<I", chunk, 28 + 4 * i)[0]
                    if utf8:
                        def _len8(pos: int) -> tuple[int, int]:
                            v = chunk[pos]
                            if v < 0x80:
                                return v, pos + 1
                            return ((v & 0x7F) << 8) | chunk[pos + 1], pos + 2
                        _, p = _len8(p)
                        length, p = _len8(p)
                        strings.append(
                            chunk[p:p + length].decode("utf-8", "replace"))
                    else:
                        length = struct.unpack_from("<H", chunk, p)[0]
                        p += 2
                        if length & 0x8000:
                            length = ((length & 0x7FFF) << 16) | \
                                struct.unpack_from("<H", chunk, p)[0]
                            p += 2
                        strings.append(chunk[p:p + length * 2].decode(
                            "utf-16-le", "replace"))
            elif typ == 0x0102 and strings:  # ResXMLTree start element
                _ns, name_idx = struct.unpack_from("<II", chunk, 16)
                attr_start, attr_size, attr_count = struct.unpack_from(
                    "<HHH", chunk, 24)
                element = strings[name_idx] if name_idx < len(strings) else ""
                attrs: dict[str, object] = {}
                base = 16 + attr_start
                for i in range(attr_count):
                    a = base + i * attr_size
                    if a + 20 > len(chunk):
                        break
                    _ans, aname, raw = struct.unpack_from("<III", chunk, a)
                    _vs, _vz, vtype, vdata = struct.unpack_from(
                        "<HBBI", chunk, a + 12)
                    key = strings[aname] if aname < len(strings) else ""
                    if raw != 0xFFFFFFFF and raw < len(strings):
                        attrs[key] = strings[raw]
                    elif vtype == 0x03 and vdata < len(strings):
                        attrs[key] = strings[vdata]
                    else:
                        attrs[key] = vdata
                if element == "manifest":
                    package = str(attrs.get("package") or "")
                elif element in counts:
                    counts[element] += 1
                elif element in ("uses-permission",
                                 "uses-permission-sdk-23") \
                        and isinstance(attrs.get("name"), str):
                    permissions.append(attrs["name"])  # type: ignore[arg-type]
            off += size
        if not package and not permissions and not any(counts.values()):
            return {}
        return {
            "package": package,
            "permissions": sorted(set(permissions)),
            "components": {
                "Activities": counts["activity"] + counts["activity-alias"],
                "Services": counts["service"],
                "Receivers": counts["receiver"],
                "Providers": counts["provider"],
            },
        }
    except Exception:
        return {}


def _androguard_metadata_inprocess(apk_path: Path) -> dict:
    """Package/permissions via Androguard when installed; else {}."""
    logging.getLogger("androguard").setLevel(logging.WARNING)
    try:
        from loguru import logger as _loguru_logger
        _loguru_logger.disable("androguard")
    except Exception:
        pass
    try:
        import androguard  # type: ignore
        from androguard.core.apk import APK  # type: ignore
    except Exception:
        return {}
    try:
        apk = APK(str(apk_path))
        return {"package": apk.get_package() or "",
                "permissions": sorted(apk.get_permissions() or []),
                "version_name": apk.get_androidversion_name() or "",
                "main_activity": apk.get_main_activity() or "",
                "activities": len(apk.get_activities() or []),
                "services": len(apk.get_services() or []),
                "receivers": len(apk.get_receivers() or []),
                "providers": len(apk.get_providers() or []),
                "androguard_version": getattr(
                    androguard, "__version__", "installed")}
    except Exception:
        return {}


def _androguard_metadata(apk_path: Path, budget_mb: int = 512,
                         timeout_seconds: int = 60) -> dict:
    """Androguard metadata in a capped subprocess.

    Androguard is the third engine and gets its own share of the
    available-RAM budget. Running it in a subprocess means its memory
    is fully freed before the JADX/Apktool JVMs start, a timeout
    bounds it, and on POSIX an RLIMIT_AS cap enforces the budget.
    Failure returns {} -- the built-in manifest parser still runs,
    so metadata loss never fakes a result.
    """
    if os.environ.get("AMASA_ANDROGUARD_INPROCESS") == "1":
        return _androguard_metadata_inprocess(apk_path)
    import json as _json
    import subprocess
    import sys
    code = (
        "import json,sys;"
        "budget=int(sys.argv[2])*1024*1024;"
        "\ntry:\n import resource;"
        "resource.setrlimit(resource.RLIMIT_AS,(budget,budget))"
        "\nexcept Exception: pass\n"
        "from pathlib import Path;"
        "from amasa.apk_scan import _androguard_metadata_inprocess;"
        "print(json.dumps(_androguard_metadata_inprocess(Path(sys.argv[1]))))"
    )
    try:
        proc = subprocess.run(
            [sys.executable, "-c", code, str(apk_path), str(budget_mb)],
            capture_output=True, text=True, timeout=timeout_seconds)
        if proc.returncode != 0 or not proc.stdout.strip():
            return {}
        meta = _json.loads(proc.stdout.strip().splitlines()[-1])
        return meta if isinstance(meta, dict) else {}
    except Exception:
        return {}


def safe_apk_filename(apk_name: str) -> str:
    """Windows-safe display/temp filename (issue 14, 2026-12-28).

    Upload names containing < > : " / \\ | ? * crash on Windows when
    used as a temp path. The scan always writes to its own safe name.
    """
    name = Path(apk_name or "uploaded.apk").name
    name = re.sub(r"[^A-Za-z0-9._-]+", "_", name).strip("._")
    if not name.lower().endswith(".apk"):
        name = (name or "uploaded") + ".apk"
    return name[:80] if len(name) > 80 else name


def analyze_apk(apk_bytes: bytes, apk_name: str) -> Job:
    """Bytes wrapper kept for tests/scripts; web uploads stream to disk."""
    if not apk_bytes:
        raise ValueError("Empty file uploaded")
    if len(apk_bytes) > MAX_APK_BYTES:
        raise ApkTooLargeError(
            "APK is larger than the 200 MB upload limit. "
            "Upload an APK of 200 MB or smaller.")
    with tempfile.NamedTemporaryFile(suffix=".apk", delete=False) as tmp:
        tmp.write(apk_bytes)
        tmp_path = Path(tmp.name)
    try:
        return analyze_apk_file(tmp_path, apk_name)
    finally:
        tmp_path.unlink(missing_ok=True)


def analyze_apk_file(apk_path: Path, apk_name: str,
                     work_dir_parent: Path | None = None,
                     on_job_ready=None) -> Job:
    """Scan a real APK file and return a completed Job with all 3 engines.

    Built-in ZIP/DEX strings and Androguard metadata run first, then
    JADX+Apktool run in PARALLEL by default (local Windows/Kali PC).
    Railway auto-detects to sequential, where parallel JVMs OOM-killed
    the container (verified 2026-12-28). Override with
    AMASA_EXTRACTION=parallel|sequential|auto (default auto). The file
    is hashed/read from disk in chunks, never held fully in RAM.
    """
    apk_path = Path(apk_path)
    try:
        apk_size = apk_path.stat().st_size
    except OSError as exc:
        raise ValueError(f"Uploaded APK could not be read: {exc}") from exc
    if apk_size == 0:
        raise ValueError("Empty file uploaded")
    if apk_size > MAX_APK_BYTES:
        raise ApkTooLargeError(
            "APK is larger than the 200 MB upload limit. "
            "Upload an APK of 200 MB or smaller.")
    if not zipfile.is_zipfile(apk_path):
        raise ValueError("Not a valid APK/ZIP file")
    digest = hashlib.sha256()
    with apk_path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            digest.update(chunk)
    sha256 = digest.hexdigest()
    job_id = f"scan-{sha256[:12]}"
    safe_name = safe_apk_filename(apk_name)

    scan_started = time.monotonic()
    # RAM plan first: all three engines (JADX/Apktool JVMs +
    # Androguard Python) share the available-RAM budget, and the
    # Androguard caps below bound what this process may hold.
    plan = extraction_plan()
    andro_caps = plan["androguard_caps"]
    # Bounded scan: a large APK must finish with an honest partial
    # result, never hang indefinite (759s scan lost to cleanup).
    timeouts = scan_timeouts(apk_size / 1048576)
    total_budget = float(timeouts["scan_timeout_seconds"])
    with _scan_work_dir(work_dir_parent) as work:

        # --- built-in DEX/manifest string tree (Androguard slot) ---
        strings_dir = work / "androguard_artifacts"
        strings_dir.mkdir()
        manifest_strings: list[str] = []
        manifest_bytes = b""
        dex_count = 0
        with zipfile.ZipFile(apk_path) as zf:
            members = _safe_members(zf)
            names = [m.filename for m in members]
            if "AndroidManifest.xml" not in names and not any(
                    n.endswith(".dex") for n in names):
                raise ValueError(
                    "ZIP is not an Android APK (no AndroidManifest.xml "
                    "or classes.dex found)")
            text_files = 0
            text_bytes = 0
            for info in members:
                if info.file_size > MAX_ENTRY_BYTES or info.is_dir():
                    continue
                name = info.filename.replace("\\", "/")
                base = Path(name).name
                is_core = base.endswith(".dex") or base in (
                    "AndroidManifest.xml", "resources.arsc")
                is_text = (Path(name).suffix.lower() in _TEXT_SUFFIXES
                           and name.startswith(
                               ("assets/", "res/", "META-INF/"))
                           and info.file_size <= 1024 * 1024
                           and text_files < 1000
                           and text_bytes < andro_caps["text_bytes_cap"])
                if not (is_core or is_text):
                    continue  # never read images/native libs into RAM
                try:
                    data = zf.read(info)
                except Exception:
                    continue
                if is_core:
                    strings = extract_strings(data, andro_caps["max_strings"])
                    if base == "AndroidManifest.xml":
                        manifest_strings = strings
                        manifest_bytes = data
                    if base.endswith(".dex"):
                        dex_count += 1
                    (strings_dir / f"{base}.strings.txt").write_text(
                        _strings_document(strings), encoding="utf-8")
                elif is_text:
                    text_files += 1
                    text_bytes += len(data)
                    text = data.decode("utf-8", "ignore")
                    # Binary XML under res/ yields garbage as text; its
                    # strings are still useful, so keep extracted strings.
                    if "\x00" in text[:200]:
                        text = _strings_document(extract_strings(data, andro_caps["max_strings"]))
                    out = strings_dir / (name.replace("/", "__") + ".txt")
                    out.write_text(text, encoding="utf-8")

        meta = _androguard_metadata(apk_path, plan["memory_budget_mb"]["androguard"], andro_caps["metadata_timeout_seconds"])
        axml = parse_binary_manifest(manifest_bytes)
        permissions = meta.get("permissions") or axml.get("permissions") \
            or sorted(set(_PERMISSION.findall(" ".join(manifest_strings))))
        # Package from the manifest element itself; the string-pool guess
        # is only a last resort and must skip library packages that appear
        # before the app package (androidx.startup etc.).
        package = meta.get("package") or axml.get("package") or next(
            (s for s in manifest_strings
             if _PACKAGE.match(s) and not s.startswith(
                 ("android.", "androidx.", "com.google.", "kotlin.",
                  "kotlinx.", "org.jetbrains."))), "")
        andro_version = (
            f"Androguard {meta.get('androguard_version', '')} "
            "(real library: package/permissions/components) + "
            "built-in DEX string detectors"
            if meta else
            "Built-in DEX Analysis (androguard package not installed)")

        results, coverage, versions, durations, raw = [], {}, {}, {}, {}
        # Parallel JADX+Apktool by default locally; Railway sequential.
        # Per-engine cap, further bounded by the total scan budget
        # minus a reserve for rule scanning, so the whole scan ends
        # with a partial result instead of hanging.
        elapsed = time.monotonic() - scan_started
        reserve = 240.0
        engine_timeout = int(max(30, min(
            timeouts["engine_timeout_seconds"],
            total_budget - elapsed - reserve)))
        plan["scan_timeout_seconds"] = total_budget
        plan["engine_timeout_seconds"] = engine_timeout
        plan["engine_status"] = {}

        def _run_external(engine: str) -> dict:
            try:
                return run_external_engine(
                    engine, apk_path, work / f"{engine}_artifacts",
                    engine_timeout, heap_mb=plan["heap_mb"][engine],
                    threads=plan["jadx_threads"] if engine == "jadx" else None)
            except Exception as exc:  # never fake success
                return {"engine": engine, "status": "engine_error",
                        "detail": str(exc)}

        external_started = time.monotonic()
        if plan["mode"] == "parallel":
            with ThreadPoolExecutor(max_workers=2) as pool:
                futures = {e: pool.submit(_run_external, e)
                           for e in ("jadx", "apktool")}
                external_runs = {e: f.result() for e, f in futures.items()}
        else:
            external_runs = {e: _run_external(e)
                             for e in ("jadx", "apktool")}
        plan["external_wall_seconds"] = round(
            time.monotonic() - external_started, 3)
        # Rule-scan the three artifact trees in parallel: sequential
        # scanning starved the last engine of deadline on large APKs
        # (androguard got 15s after jadx+apktool ate the budget).
        remaining = total_budget - (time.monotonic() - scan_started)
        tree_deadline = max(30.0, min(240.0, remaining))

        def _scan_one(engine: str):
            if engine == "androguard":
                res, cov = scan_artifact_tree(
                    engine, strings_dir, job_id=job_id, apk_sha256=sha256,
                    engine_version=andro_version,
                    raw_output_ref="dex/manifest string extraction",
                    app_package=package, deadline_seconds=tree_deadline)
                return engine, res, cov, andro_version, (
                    "timeout_partial" if cov.get("timed_out")
                    else "completed"), None
            out_dir = work / f"{engine}_artifacts"
            run = external_runs[engine]
            if run["status"] in ("completed", "completed_partial",
                                 "timeout_partial"):
                version = shutil.which(engine) or engine
                res, cov = scan_artifact_tree(
                    engine, out_dir, job_id=job_id, apk_sha256=sha256,
                    engine_version=f"{engine} binary ({version})",
                    raw_output_ref=(run.get("detail")
                                    or run.get("stdout_tail", "")[-500:]),
                    app_package=package,
                    deadline_seconds=tree_deadline)
                if run["status"] in ("timeout_partial",
                                     "completed_partial"):
                    cov["engine_timed_out"] = (
                        run["status"] == "timeout_partial")
                    cov["truncation_warning"] = (
                        run.get("detail", "Engine partial; partial "
                                           "artifacts scanned."))
                return engine, res, cov, f"{engine} binary", \
                    run["status"], run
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
            return engine, res, cov, f"{engine} unavailable", \
                run["status"], run

        with ThreadPoolExecutor(max_workers=3) as pool:
            scanned = list(pool.map(_scan_one, ENGINES))
        for engine, res, cov, version, status, run in scanned:
            results.extend(res)
            coverage[engine] = cov
            versions[engine] = version
            plan["engine_status"][engine] = status
            if run is not None:
                raw[engine] = run
                durations[engine] = run.get("duration_seconds")
            if durations.get(engine) is None and res:
                durations[engine] = res[0].duration_seconds

        plan["total_scan_seconds"] = round(
            time.monotonic() - scan_started, 3)
        job = Job(
            job_id=job_id, apk_name=safe_name, apk_sha256=sha256,
            package=package, apk_size_mb=round(apk_size / 1e6, 2),
            synthetic=False, engine_versions=versions,
            engine_durations=durations, artifact_coverage=coverage,
            results=results,
            raw_outputs={**raw, "extraction": plan,
                         "androguard_metadata": meta,
                         "permissions": permissions,
                         "components": axml.get("components"),
                         "dex_files": dex_count,
                         "manifest_strings": len(manifest_strings)})
        # Save BEFORE temp cleanup: even if Windows then refuses to
        # delete the extraction tree, the result is already stored.
        if on_job_ready is not None:
            on_job_ready(job)
    return job
