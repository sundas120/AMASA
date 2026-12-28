# P1 Coverage Matrix — Dual Catalog v2 (28 P1 rules)

Generated 2026-12-25 from `dynahook/data/dual_catalog_v2.json` (AM-001..AM-110; P1=28, P2=72, P3=10), AMASA v1 catalog `amasa/catalog.py` (110 detectors), DynaHook `hooks/*.yml` (8 modules), `dynahook/evidence/` and `dynahook/trigger/`. Identical copy in AMASA and DynaHook (`docs/P1_COVERAGE.md`).

## How to read this (honest status)

- **Static detector exists?** Explicit mapping only, by CWE + title keywords to a named v1 rule. `Partial` = adjacent/generic detector, not the v2 rule as written. `No` = no v1 detector.
- **Dynamic validation exists?** Named hook YAML module and/or evidence rule in code. **On-device, only agent hello is verified** (AndroGoat + allsafe matrix, 2026-12-25). P2 GOT native hooks and P3 ART Java hooks are built/host-tested but **pending on-device**, so no P1 rule below is dynamically *proven* yet — `Yes (host)` means the hook+evidence code exists, not that it has fired on a device.
- **Benchmark APK expected** = app expected to exercise the rule (allsafe / OVAA / DIVA / AndroGoat). `expected` = not yet verified by a DynaHook run; upstream-noted items cite the app's own release notes. See `benchmarks/*.expected.yml` (DynaHook) — those are targets, not results.
- **Status**: `implemented` = explicit static detector + hook YAML + evidence rule in code (host level); `partial` = one side missing/adjacent; `unsupported` = neither side.

## Summary counts (P1 = 28)

| Dimension | Yes | Partial | No |
|---|---:|---:|---:|
| Static detector (AMASA v1) | 23 | 4 | 1 |
| Dynamic validation code (hook/evidence) | 6 | 15 | 7 |

| Overall status | Count |
|---|---:|
| implemented (host code; on-device pending) | 6 |
| partial | 21 |
| unsupported | 1 |
| **Total** | **28** |

P1 by category: Configuration, privacy and dependencies 1, Cryptography 8, Network and TLS 6, Storage and secrets 10, WebView 3.

## Matrix

| Rule | Category | Static detector exists? | Dynamic validation exists? | Benchmark APK expected | Status |
|---|---|---|---|---|---|

| AM-001 Weak security hashing (CWE-327) | Cryptography | Yes — AMASA-CRYPTO-003/004 (MD5/SHA-1; v1 CWE-328 vs v2 CWE-327) | Partial — hooks/crypto.yml MessageDigest.getInstance; evidence weak_crypto is Cipher-centric, no digest-purpose rule; ART hooks pending (P3), hello only on-device | allsafe / AndroGoat (expected, not verified) | partial |
| AM-002 Broken symmetric cipher (CWE-327) | Cryptography | Yes — AMASA-CRYPTO-002 (DES/3DES; RC4 not named) | Yes (host) — hooks/crypto.yml Cipher.getInstance/doFinal + evidence weak_crypto; ART pending, hello only on-device | allsafe / AndroGoat (expected) | implemented |
| AM-003 ECB mode for sensitive data (CWE-327) | Cryptography | Yes — AMASA-CRYPTO-001 (ECB) | Yes (host) — hooks/crypto.yml Cipher.getInstance/doFinal + evidence weak_crypto; ART pending | allsafe (expected) | implemented |
| AM-004 Hardcoded symmetric key (CWE-321) | Cryptography | Yes — AMASA-CRYPTO-006 (hardcoded key; v1 CWE-798 vs v2 CWE-321) | Yes (host) — hooks/crypto.yml SecretKeySpec + evidence hardcoded_secret; ART pending | OVAA (hardcoded AES key, per upstream release notes) | implemented |
| AM-005 Predictable CBC IV (CWE-329) | Cryptography | Yes — AMASA-CRYPTO-007 (static IV, CWE-329) | Partial — hooks/crypto.yml has no IvParameterSpec hook; no IV evidence rule; hello only | AndroGoat (expected) | partial |
| AM-007 Non-cryptographic PRNG in security flow (CWE-338) | Cryptography | Yes — AMASA-CRYPTO-005 (java.util.Random, CWE-338) | No — no Random/SecureRandom hook, no evidence rule; hello only | allsafe (expected) | partial |
| AM-009 Undersized RSA key (CWE-326) | Cryptography | Yes — AMASA-CRYPTO-015 (RSA <=1024, CWE-326) | No — no KeyPairGenerator/key-size hook or evidence rule; hello only | — none confirmed | partial |
| AM-011 Weak password KDF parameters (CWE-916) | Cryptography | Yes — AMASA-CRYPTO-009 (low PBKDF2, CWE-916) | No — no PBEKeySpec/SecretKeyFactory hook or evidence rule; hello only | — none confirmed | partial |
| AM-019 Cleartext communication (CWE-319) | Network and TLS | Yes — AMASA-NETWORK-001/002 (cleartext, CWE-319) | Yes (host) — hooks/network.yml URL.openConnection + hooks/native_libc.yml connect/SSL_read/SSL_write + evidence cleartext_http; GOT (P2)/ART (P3) pending on-device | AndroGoat / allsafe (expected) | implemented |
| AM-020 TLS certificate-chain validation bypass (CWE-295) | Network and TLS | Yes — AMASA-NETWORK-004 (accept-all TrustManager, CWE-295) | Partial — hooks/network.yml SSLContext.init/CertificatePinner.check (no TrustManager hook); evidence ssl_validation_disabled expects trust_probe event not yet produced on-device | AndroGoat / allsafe (expected) | partial |
| AM-021 TLS hostname verification bypass (CWE-297) | Network and TLS | Yes — AMASA-NETWORK-005 (accept-all HostnameVerifier, CWE-297) | Partial — no HostnameVerifier hook; evidence ssl_validation_disabled is generic; hello only | AndroGoat (expected) | partial |
| AM-022 Obsolete TLS protocol (CWE-327) | Network and TLS | Yes — AMASA-NETWORK-007 (weak TLS versions; v1 CWE-326 vs v2 CWE-327) | Partial — hooks/network.yml SSLContext.init only; no negotiated-protocol evidence rule | — none confirmed | partial |
| AM-023 Weak TLS cipher suite (CWE-327) | Network and TLS | Yes — AMASA-NETWORK-015 (weak TLS cipher suites; v1 CWE-326) | No — no cipher-suite hook or evidence rule; hello only | — none confirmed | partial |
| AM-028 Authentication token in URL (CWE-598) | Network and TLS | Yes — AMASA-AUTH-011 (token in URL, CWE-598) | Partial — hooks/network.yml URL.openConnection could capture URL; no token-in-URL evidence rule (cleartext_http is closest) | — none confirmed | partial |
| AM-029 Embedded private key in active workflow (CWE-321) | Storage and secrets | Partial — AMASA-CRYPTO-006 / AMASA-CODE-017 are hardcoded key/secret generically; no embedded-private-key-specific detector | Partial — hooks/crypto.yml SecretKeySpec + evidence hardcoded_secret; no private-key fingerprint match; ART pending | — none confirmed | partial |
| AM-030 Hardcoded authentication credential (CWE-798) | Storage and secrets | Yes — AMASA-AUTH-005 (hardcoded credentials, CWE-798) | Partial — no authentication hook; evidence hardcoded_secret can match runtime use if another hook captures it; hello only | OVAA (hardcoded dev credentials, upstream notes) / DIVA | partial |
| AM-032 Sensitive data in logs (CWE-532) | Storage and secrets | Yes — AMASA-STORAGE-007 (logs, CWE-532) | Yes (host) — hooks/logging.yml Log.d/i/e + evidence sensitive_logging; ART pending | DIVA (insecure logging) / OVAA (credential logging, upstream notes) | implemented |
| AM-033 Unprotected SharedPreferences secrets (CWE-312) | Storage and secrets | Yes — AMASA-STORAGE-001 (SharedPreferences; v1 CWE-922 vs v2 CWE-312) | Yes (host) — hooks/storage.yml SharedPreferences.Editor.putString + evidence insecure_storage; ART pending | DIVA / allsafe (expected) | implemented |
| AM-034 Unprotected database secrets (CWE-312) | Storage and secrets | Yes — AMASA-STORAGE-002/012 (plaintext/unencrypted DB, CWE-312/311) | Partial — hooks/storage.yml SQLiteDatabase.execSQL only (no insert/query/open hooks); evidence insecure_storage exists; ART pending | DIVA (expected) | partial |
| AM-035 Unprotected internal file secrets (CWE-312) | Storage and secrets | Partial — AMASA-STORAGE-004/005/009 cover world-accessible/cache files, not internal-file secrets specifically | Partial — hooks/storage.yml FileOutputStream.<init> + evidence insecure_storage; no internal-vs-external path distinction | DIVA (temp-file storage, expected) | partial |
| AM-036 Sensitive data in shared storage (CWE-922) | Storage and secrets | Yes — AMASA-STORAGE-003 (external storage; v1 CWE-922 vs v2 CWE-922) | Partial — hooks/storage.yml FileOutputStream only; no shared-storage path/visibility check or second-app verification | AndroGoat / DIVA (expected) | partial |
| AM-039 Sensitive clipboard exposure (CWE-200) | Storage and secrets | Yes — AMASA-STORAGE-008 (clipboard; v1 CWE-359 vs v2 CWE-200) | No — no ClipboardManager hook or evidence rule; hello only | — none confirmed | partial |
| AM-041 Sensitive screenshots and recents previews (CWE-200) | Storage and secrets | Yes — AMASA-STORAGE-014 (FLAG_SECURE missing; v1 CWE-359 vs v2 CWE-200) | Partial — benchmark workflow captures screenshot (visual check only); no FLAG_SECURE hook/evidence rule | AndroGoat (expected) | partial |
| AM-043 Sensitive lock-screen notifications (CWE-200) | Storage and secrets | No — no notification/lock-screen detector in v1 catalog | No — no NotificationManager hook or evidence rule; hello only | — none confirmed | unsupported |
| AM-065 WebView SSL error bypass (CWE-295) | WebView | Yes — AMASA-NETWORK-006/008 (SSL error proceeds, CWE-295) | Partial — hooks/webview.yml has loadUrl/addJavascriptInterface/setJavaScriptEnabled, no onReceivedSslError hook; evidence ssl_validation_disabled/webview_misconfig generic | allsafe / AndroGoat (expected) | partial |
| AM-072 Insecure mixed content (CWE-319) | WebView | Partial — AMASA-PLATFORM-008 (WebView JS) is adjacent; no mixed-content detector | Partial — hooks/webview.yml has no setMixedContentMode hook; evidence webview_misconfig generic | — none confirmed | partial |
| AM-073 Production WebView debugging (CWE-489) | WebView | Partial — AMASA-CODE-012/PLATFORM-011 cover debug code/debuggable, not WebView debugging specifically | No — no setWebContentsDebuggingEnabled hook or evidence rule; hello only | — none confirmed | partial |
| AM-107 Debuggable production app (CWE-489) | Configuration, privacy and dependencies | Yes — AMASA-PLATFORM-011 (debuggable flag, CWE-489) | Partial — agent wrap/hello proves injection on the lab build, not debugger-attachability of a release build; no evidence rule | DIVA (debug build, expected) | partial |

## P3 rules (10) — unsupported / partial rationale

P3 in dual catalog v2 is a priority tier, not DynaHook phase P3 (ART hooks) — both are pending, which is exactly why most of these cannot be validated yet.

| Rule | Category | Static (v1) | Dynamic | Status | Rationale |
|---|---|---|---|---|---|
| AM-063 Task-affinity hijacking (CWE-1021) | Components and IPC | Partial — AMASA-PLATFORM-014 tapjacking (CWE-1021) is adjacent, not task-affinity | No | unsupported | No task/UI-association test harness; needs isolated Android-version UI verification, absent. |
| AM-086 Regular-expression denial of service (CWE-1333) | Code and native security | Yes — AMASA-CODE-010 ReDoS patterns (CWE-1333) | No | partial | Static only; no bounded-latency dynamic harness with resource limits. |
| AM-087 Unbounded archive decompression (CWE-409) | Code and native security | Partial — AMASA-CODE-008 Zip Slip is traversal, not decompression-bomb limits | No | partial | No archive-expansion fixture/limit-enforcement test; native/archive tooling absent. |
| AM-088 Native out-of-bounds read (CWE-125) | Code and native security | Partial — AMASA-CODE-011 unsafe JNI patterns (CWE-120) generic | No | unsupported | Native OOB read needs sanitizer (ASan/HWASan) harness; no native sanitizer tooling, GOT/inline hooks pending on-device. |
| AM-089 Native out-of-bounds write (CWE-787) | Code and native security | Partial — AMASA-CODE-011 generic | No | unsupported | Native OOB write needs sanitizer-confirmed harness; absent (see AM-088). |
| AM-090 Native use-after-free (CWE-416) | Code and native security | No specific detector | No | unsupported | Use-after-free needs sanitizer lifetime evidence in isolated native harness; absent. |
| AM-091 Native integer overflow affecting allocation (CWE-190) | Code and native security | No specific detector | No | unsupported | Integer-overflow-to-allocation needs native trace/sanitizer; absent. |
| AM-092 Native format-string vulnerability (CWE-134) | Code and native security | No specific detector | No | unsupported | Format-string verification needs native fixture + benign-marker harness; absent. |
| AM-101 Missing step-up for high-risk action (CWE-306) | Authentication and authorization | Yes — AMASA-AUTH-007 sensitive actions without re-auth (CWE-306) | No | partial | Static only; no step-up workflow trigger (trigger engine covers exported components/deep links/UI explore only). |
| AM-108 Known vulnerable dependency with affected behavior (CWE-1395) | Configuration, privacy and dependencies | Partial — AMASA-CODE-016 outdated libraries (v1 CWE-1104 vs v2 CWE-1395) | No | unsupported | No CVE/dependency database and no affected-behavior dynamic test; version presence alone is not the v2 rule. |

P3 summary: partial 3, unsupported 7, implemented 0 (of 10). Native-memory rules AM-088..AM-092 are unsupported until sanitizer/native harness tooling exists; do not claim them from static patterns.

## Next steps to move partial → implemented

1. P2 GOT hooks on-device (libc/SSL) — unlocks AM-019/020 evidence.
2. P3 ART hooks on-device (Cipher/MessageDigest/Log/storage/WebView) — unlocks the 6 host-implemented rules as proven.
3. Add missing hooks: IvParameterSpec, Random, KeyPairGenerator, PBEKeySpec, HostnameVerifier, ClipboardManager, onReceivedSslError, setMixedContentMode, setWebContentsDebuggingEnabled, NotificationManager (+ AM-043 static detector).
4. Run `benchmark-matrix` workflow (DynaHook) and replace `expected` benchmark cells with observed result.json evidence.

