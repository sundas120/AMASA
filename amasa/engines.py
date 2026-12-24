"""Engine adapters for JADX / Apktool / Androguard outputs.

Every one of the 110 catalog rules has an ACTIVE detector:

- Presence detectors fire when a vulnerable pattern is observed in the
  engine's text artifacts (decompiled Java/Kotlin, smali, manifest /
  resources XML, native sources, build files).
- Absence detectors cover "missing control" rules (no certificate
  pinning, no root detection, ...): they fire, as *inferred* evidence
  with lower confidence, when the control pattern is not observed
  anywhere in the scanned artifact tree, and clear when it is.

Each detector ships a vulnerable example (presence) or a control example
(absence); the test-suite proves every detector fires on its vulnerable
fixture and clears on its control fixture, for every applicable engine.

Honesty rules still apply: a missing engine/artifact is NOT_EVALUATED
(never NOT_FOUND), findings are indicators requiring analyst
verification, and original engine output is preserved in
``Job.raw_outputs``.
"""
from __future__ import annotations

import os
import re
import shutil
import subprocess
import time
from pathlib import Path

from .catalog import get_catalog
from .models import ENGINES, EngineResult, Evidence, ResultStatus, utc_now_iso

# rule_id -> (regex, vulnerable example that must match)
PRESENCE_DETECTORS: dict[str, tuple[str, str]] = {
    # STORAGE
    "AMASA-STORAGE-001": (r"getSharedPreferences|SharedPreferences",
                          'SharedPreferences prefs = getSharedPreferences("user", 0);'),
    "AMASA-STORAGE-002": (r"(?i)(create table|insert into)[^;]*(password|token|secret)",
                          "CREATE TABLE users(id INTEGER, password TEXT);"),
    "AMASA-STORAGE-003": (r"getExternalStorage|Environment\.getExternal|/sdcard/",
                          "File f = new File(Environment.getExternalStorageDirectory(), \"data.txt\");"),
    "AMASA-STORAGE-004": (r"MODE_WORLD_READABLE",
                          "openFileOutput(\"data\", Context.MODE_WORLD_READABLE);"),
    "AMASA-STORAGE-005": (r"MODE_WORLD_WRITABLE",
                          "openFileOutput(\"data\", Context.MODE_WORLD_WRITABLE);"),
    "AMASA-STORAGE-006": (r"android:allowBackup\s*=\s*\"true\"",
                          '<application android:allowBackup="true">'),
    "AMASA-STORAGE-007": (r"Log\.[dievw]\s*\([^)]*(?i:password|token|secret|api[_-]?key)",
                          'Log.d(TAG, "login password=" + password);'),
    "AMASA-STORAGE-008": (r"ClipboardManager|setPrimaryClip",
                          "clipboard.setPrimaryClip(ClipData.newPlainText(\"token\", token));"),
    "AMASA-STORAGE-009": (r"getCacheDir\s*\(\s*\)[^;]*(?i:token|password|secret|session)",
                          'File f = new File(getCacheDir(), "session_token.txt");'),
    "AMASA-STORAGE-010": (r"createTempFile\s*\(",
                          'File tmp = File.createTempFile("export", ".csv");'),
    "AMASA-STORAGE-011": (r"putExtra\s*\([^)]*(?i:password|token|secret)",
                          'intent.putExtra("auth_token", token);'),
    "AMASA-STORAGE-012": (r"Realm\.getDefaultInstance|RealmConfiguration|SQLiteOpenHelper",
                          "Realm realm = Realm.getDefaultInstance();"),
    "AMASA-STORAGE-013": (r"(?i)(db|database)_?password\s*=\s*\"[^\"]+\"",
                          'String dbPassword = "SuperSecret123";'),
    "AMASA-STORAGE-015": (r"setDomStorageEnabled\s*\(\s*true\s*\)",
                          "webView.getSettings().setDomStorageEnabled(true);"),
    # CRYPTO
    "AMASA-CRYPTO-001": (r"AES/ECB|DES/ECB|\"ECB\"",
                         'Cipher.getInstance("AES/ECB/PKCS5Padding");'),
    "AMASA-CRYPTO-002": (r"\"DES(/|\")|DESede",
                         'Cipher.getInstance("DES/CBC/PKCS5Padding");'),
    "AMASA-CRYPTO-003": (r"MessageDigest\.getInstance\(\s*\"MD5\"",
                         'MessageDigest.getInstance("MD5");'),
    "AMASA-CRYPTO-004": (r"MessageDigest\.getInstance\(\s*\"SHA-?1\"",
                         'MessageDigest.getInstance("SHA-1");'),
    "AMASA-CRYPTO-005": (r"new\s+Random\s*\(|java\.util\.Random",
                         "Random random = new Random();"),
    "AMASA-CRYPTO-006": (r"SecretKeySpec\s*\(\s*\"[^\"]+\"\.getBytes",
                         'new SecretKeySpec("hardcodedkey1234".getBytes(), "AES");'),
    "AMASA-CRYPTO-007": (r"IvParameterSpec\s*\(\s*\"[^\"]+\"",
                         'new IvParameterSpec("1234567890abcdef".getBytes());'),
    "AMASA-CRYPTO-008": (r"(?i)(static\s+final\s+String\s+salt|salt\s*=\s*\"[^\"]+\")",
                         'private static final String salt = "fixedsalt";'),
    "AMASA-CRYPTO-009": (r"PBEKeySpec\s*\([^)]*,\s*(?:[0-9]{1,4})\s*[,\)]",
                         "new PBEKeySpec(password, salt, 1000, 256);"),
    "AMASA-CRYPTO-010": (r"RSA/ECB/PKCS1Padding|Cipher\.getInstance\(\s*\"RSA\"\s*\)",
                         'Cipher.getInstance("RSA/ECB/PKCS1Padding");'),
    "AMASA-CRYPTO-011": (r"(?i)custom\w*\s*(cipher|encrypt)|xor\w*\s*encrypt|class\s+\w*(CustomCipher|MyEncryption)",
                         "class CustomCipher { byte[] encrypt(byte[] data) { return data; } }"),
    "AMASA-CRYPTO-012": (r"(?i)keystore.*(password\s*=\s*\"|setKeyEntry)",
                         'KeyStore ks = KeyStore.getInstance("AndroidKeyStore"); char[] password = "hardcoded".toCharArray();'),
    "AMASA-CRYPTO-013": (r"Base64\.(encode|decode)",
                         "String encrypted = Base64.encodeToString(data, Base64.DEFAULT);"),
    "AMASA-CRYPTO-014": (r"AES/CBC",
                         'Cipher.getInstance("AES/CBC/PKCS5Padding");'),
    "AMASA-CRYPTO-015": (r"initialize\s*\(\s*(512|1024)\s*\)|secp192|prime192",
                         "keyPairGenerator.initialize(1024);"),
    # AUTH
    "AMASA-AUTH-001": (r"FingerprintManager|BiometricPrompt[^;]*authenticate\s*\(\s*\)",
                       "FingerprintManager manager = getSystemService(FingerprintManager.class);"),
    "AMASA-AUTH-003": (r"(?i)putString\s*\(\s*\"password\"",
                       'prefs.edit().putString("password", password).apply();'),
    "AMASA-AUTH-005": (r"(?i)(password|passwd)\s*=\s*\"[^\"]{3,}\"",
                       'String password = "admin123";'),
    "AMASA-AUTH-006": (r"(?i)putString\s*\(\s*\"(access_)?token\"",
                       'prefs.edit().putString("access_token", token).apply();'),
    "AMASA-AUTH-008": (r"getQueryParameter\s*\(\s*\"(token|code|access_token)\"",
                       'String token = uri.getQueryParameter("token");'),
    "AMASA-AUTH-009": (r"response_type=token",
                       'String url = "https://auth.example.com/oauth?response_type=token";'),
    "AMASA-AUTH-010": (r"(?i)JWT\.decode|DecodedJWT|decodeJwt",
                       "DecodedJWT jwt = JWT.decode(token);"),
    "AMASA-AUTH-011": (r"https?://[^\s\"']*[?&](token|access_token|session)=",
                       'String url = "https://api.example.com/data?access_token=" + token;'),
    "AMASA-AUTH-012": (r"(?i)user (not found|does not exist)|no account (found )?for",
                       'showError("User not found for this email");'),
    "AMASA-AUTH-013": (r"setDeviceCredentialAllowed\s*\(\s*true\s*\)|DEVICE_CREDENTIAL",
                       "builder.setDeviceCredentialAllowed(true);"),
    # NETWORK
    "AMASA-NETWORK-001": (r"http://(?!schemas\.android\.com|www\.w3\.org)[A-Za-z0-9.\-]+",
                          'String url = "http://api.example.com/login";'),
    "AMASA-NETWORK-002": (r"usesCleartextTraffic\s*=\s*\"true\"|cleartextTrafficPermitted\s*=\s*\"true\"",
                          '<application android:usesCleartextTraffic="true">'),
    "AMASA-NETWORK-004": (r"X509TrustManager|checkServerTrusted\s*\([^)]*\)\s*\{\s*\}",
                          "class MyTrustManager implements X509TrustManager { }"),
    "AMASA-NETWORK-005": (r"ALLOW_ALL_HOSTNAME_VERIFIER|HostnameVerifier[^;]*return\s+true|verify\s*\([^)]*\)\s*\{\s*return\s+true",
                          "HttpsURLConnection.setDefaultHostnameVerifier(ALLOW_ALL_HOSTNAME_VERIFIER);"),
    "AMASA-NETWORK-006": (r"onReceivedSslError[^}]*\.proceed\s*\(\s*\)|handler\.proceed\s*\(\s*\)",
                          "public void onReceivedSslError(WebView v, SslErrorHandler handler, SslError e) { handler.proceed(); }"),
    "AMASA-NETWORK-007": (r"\"SSLv3\"|\"TLSv1\"|\"TLSv1\.1\"|SSLContext\.getInstance\(\s*\"TLSv1\"",
                          'SSLContext.getInstance("TLSv1");'),
    "AMASA-NETWORK-008": (r"onReceivedSslError",
                          "public void onReceivedSslError(WebView view, SslErrorHandler handler, SslError error) { }"),
    "AMASA-NETWORK-009": (r"certificates\s+src\s*=\s*\"user\"|<certificates[^>]*user",
                          '<trust-anchors><certificates src="user"/></trust-anchors>'),
    "AMASA-NETWORK-010": (r"Log\.[dievw]\s*\([^)]*(?i:authorization|cookie|bearer)",
                          'Log.d(TAG, "Authorization: Bearer " + token);'),
    "AMASA-NETWORK-011": (r"ws://[A-Za-z0-9.\-]+",
                          'WebSocket ws = new WebSocket("ws://chat.example.com/socket");'),
    "AMASA-NETWORK-012": (r"https?://(staging|dev|test|qa)[.\-]|https?://(10\.\d+\.\d+\.\d+|192\.168\.\d+\.\d+)",
                          'String baseUrl = "https://staging-api.example.com";'),
    "AMASA-NETWORK-014": (r"AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z\-_]{20,}|(?i:api[_-]?key|aws_secret)\s*[:=]\s*\"[^\"]+\"",
                          'String api_key = "AIzaSySYNTHETICEXAMPLEKEY00000000";'),
    "AMASA-NETWORK-015": (r"SSL_RSA_WITH|TLS_RSA_WITH|_RC4_|DES_CBC|NULL_SHA|EXPORT_WITH",
                          'String[] suites = {"TLS_RSA_WITH_RC4_128_SHA"};'),
    "AMASA-NETWORK-016": (r"LOAD_CACHE_ELSE_NETWORK|setCacheMode\s*\([^)]*CACHE",
                          "webView.getSettings().setCacheMode(WebSettings.LOAD_CACHE_ELSE_NETWORK);"),
    # PLATFORM
    "AMASA-PLATFORM-001": (r"<activity[^>]*android:exported\s*=\s*\"true\"",
                           '<activity android:name=".MainActivity" android:exported="true">'),
    "AMASA-PLATFORM-002": (r"<service[^>]*android:exported\s*=\s*\"true\"",
                           '<service android:name=".SyncService" android:exported="true">'),
    "AMASA-PLATFORM-003": (r"<receiver[^>]*android:exported\s*=\s*\"true\"",
                           '<receiver android:name=".BootReceiver" android:exported="true">'),
    "AMASA-PLATFORM-004": (r"<provider[^>]*android:exported\s*=\s*\"true\"",
                           '<provider android:name=".DataProvider" android:exported="true">'),
    "AMASA-PLATFORM-005": (r"getParcelableExtra\s*\([^)]*\)[^;]*startActivity|startActivity\s*\(\s*\(Intent\)",
                           "startActivity((Intent) getIntent().getParcelableExtra(\"next\"));"),
    "AMASA-PLATFORM-006": (r"FLAG_MUTABLE",
                           "PendingIntent.getActivity(ctx, 0, intent, PendingIntent.FLAG_MUTABLE);"),
    "AMASA-PLATFORM-007": (r"getIntent\s*\(\s*\)\.getData|android:scheme\s*=",
                           "Uri data = getIntent().getData();"),
    "AMASA-PLATFORM-008": (r"setJavaScriptEnabled\s*\(\s*true\s*\)",
                           "webView.getSettings().setJavaScriptEnabled(true);"),
    "AMASA-PLATFORM-009": (r"addJavascriptInterface",
                           "webView.addJavascriptInterface(new Bridge(), \"Android\");"),
    "AMASA-PLATFORM-010": (r"setAllowFileAccess\s*\(\s*true|setAllowUniversalAccessFromFileURLs\s*\(\s*true",
                           "webView.getSettings().setAllowFileAccess(true);"),
    "AMASA-PLATFORM-011": (r"android:debuggable\s*=\s*\"true\"",
                           '<application android:debuggable="true">'),
    "AMASA-PLATFORM-012": (r"uses-permission[^>]*android\.permission\.(READ_SMS|RECORD_AUDIO|ACCESS_FINE_LOCATION|READ_CONTACTS|CAMERA)",
                           '<uses-permission android:name="android.permission.READ_SMS"/>'),
    "AMASA-PLATFORM-013": (r"(?:<uses-permission[^>]*/>\s*){8,}",
                           "".join(f'<uses-permission android:name="android.permission.P{i}"/>\n'
                                   for i in range(9))),
    "AMASA-PLATFORM-015": (r"openFile\s*\(\s*Uri|new File\s*\([^)]*getLastPathSegment",
                           "public ParcelFileDescriptor openFile(Uri uri, String mode) { return null; }"),
    "AMASA-PLATFORM-016": (r"sendBroadcast\s*\(.*putExtra\s*\([^)]*(?i:token|password|secret)",
                           'sendBroadcast(new Intent("com.example.TOKEN").putExtra("token", token));'),
    "AMASA-PLATFORM-017": (r"grantUriPermissions\s*=\s*\"true\"",
                           '<provider android:name=".Files" android:grantUriPermissions="true">'),
    # CODE
    "AMASA-CODE-001": (r"rawQuery\s*\([^)]*\+|execSQL\s*\([^)]*\+",
                       'db.rawQuery("SELECT * FROM users WHERE id=" + userId, null);'),
    "AMASA-CODE-002": (r"Runtime\.getRuntime\(\)\.exec|ProcessBuilder",
                       "Runtime.getRuntime().exec(command);"),
    "AMASA-CODE-003": (r"new File\s*\([^)]*,\s*(filename|fileName|path|input|name)\s*\)|FileInputStream\s*\([^)]*\+",
                       "File file = new File(baseDir, filename);"),
    "AMASA-CODE-004": (r"ObjectInputStream|readObject\s*\(",
                       "ObjectInputStream ois = new ObjectInputStream(input);"),
    "AMASA-CODE-005": (r"DexClassLoader|PathClassLoader",
                       "DexClassLoader loader = new DexClassLoader(path, dir, null, parent);"),
    "AMASA-CODE-006": (r"Class\.forName\s*\([^)]*(input|intent|extra|className)",
                       "Class<?> clazz = Class.forName(className);"),
    "AMASA-CODE-007": (r"DocumentBuilderFactory|SAXParserFactory|XMLReaderFactory",
                       "DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();"),
    "AMASA-CODE-008": (r"ZipInputStream|ZipEntry[^;]*getName",
                       "ZipInputStream zis = new ZipInputStream(input);"),
    "AMASA-CODE-009": (r"Log\.[dievw]\s*\([^)]*\+\s*(userInput|input|intent)",
                       'Log.d(TAG, "input: " + userInput);'),
    "AMASA-CODE-010": (r"Pattern\.compile\s*\(\s*\"[^\"]*(\(\.\+\)\+|\(\.\*\)\+|\([^)]*\+\)\+)",
                       'Pattern.compile("(a+)+$");'),
    "AMASA-CODE-011": (r"\bstrcpy\s*\(|\bgets\s*\(|\bsprintf\s*\(",
                       "strcpy(buffer, user_input);"),
    "AMASA-CODE-012": (r"BuildConfig\.DEBUG|/debug/|/test/|test[_-]?endpoint",
                       'String url = "https://api.example.com/debug/users";'),
    "AMASA-CODE-013": (r"printStackTrace\s*\(\s*\)",
                       "e.printStackTrace();"),
    "AMASA-CODE-015": (r"assets/[^\s\"']*(\.pem|\.key|secret|password|private)",
                       "assets/private_key.pem"),
    "AMASA-CODE-016": (r"okhttp:3\.|retrofit:2\.[0-5]\.|gson:2\.[0-7]\.|jackson-databind:2\.9\.",
                       "implementation 'com.squareup.okhttp3:okhttp:3.12.0'"),
    "AMASA-CODE-017": (r"(?i)(api_key|secret_key|private_key)\s*=\s*\"[^\"]+\"",
                       'const char* api_key = "native-secret-value";'),
    "AMASA-CODE-018": (r"Intent\.parseUri\s*\(",
                       "Intent intent = Intent.parseUri(uriString, 0);"),
    # RESILIENCE / PRIVACY (presence)
    "AMASA-RESILIENCE-007": (r"(?i)(password|secret|api_key)\s*=\s*\"[^\"]{4,}\"",
                             'String secret = "plain-text-secret";'),
    "AMASA-PRIVACY-001": (r"AdvertisingIdClient|getAdvertisingIdInfo|Settings\.Secure\.ANDROID_ID",
                          "String id = Settings.Secure.ANDROID_ID;"),
    "AMASA-PRIVACY-002": (r"ACCESS_FINE_LOCATION|requestLocationUpdates",
                          "locationManager.requestLocationUpdates(provider, 0, 0, listener);"),
    "AMASA-PRIVACY-003": (r"READ_CONTACTS|READ_SMS|content://sms|ContactsContract",
                          'Cursor c = resolver.query(ContactsContract.Contacts.CONTENT_URI, null, null, null, null);'),
    "AMASA-PRIVACY-004": (r"FirebaseAnalytics|FacebookSdk|AppsFlyer|Mixpanel|Amplitude",
                          "FirebaseAnalytics analytics = FirebaseAnalytics.getInstance(context);"),
    "AMASA-PRIVACY-005": (r"logEvent\s*\([^)]*(?i:email|phone|full_name)|analytics[^;]*(?i:email|phone)",
                          'analytics.logEvent("signup", bundleWithEmail); // email included'),
    "AMASA-PRIVACY-006": (r"Crashlytics[^;]*setCustomKey|Sentry[^;]*(?i:email|user)|setUserId\s*\([^)]*email",
                          'FirebaseCrashlytics.getInstance().setCustomKey("email", email);'),
    "AMASA-PRIVACY-008": (r"getDeviceId\s*\(|getImei\s*\(|getSubscriberId\s*\(",
                          "String imei = telephonyManager.getDeviceId();"),
}

# rule_id -> (control regex, control example that must match, control name)
ABSENCE_DETECTORS: dict[str, tuple[str, str, str]] = {
    "AMASA-STORAGE-014": (r"FLAG_SECURE",
                          "getWindow().setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE);",
                          "FLAG_SECURE screenshot protection"),
    "AMASA-AUTH-002": (r"(?i)token[^;]*(expir|revoke|invalidate)|sessionTimeout|refreshToken",
                       "if (token.isExpired()) { refreshToken(); }",
                       "session/token expiry handling"),
    "AMASA-AUTH-004": (r"(?i)password[^;]*(length\s*\(\s*\)\s*>=\s*(8|10|12)|matches\s*\()|PASSWORD_PATTERN|validatePassword",
                       "boolean ok = password.length() >= 12;",
                       "password policy validation"),
    "AMASA-AUTH-007": (r"(?i)reauth|confirmCredential|BiometricPrompt|requestAuthentication",
                       "BiometricPrompt prompt = new BiometricPrompt(this, executor, callback);",
                       "re-authentication for sensitive actions"),
    "AMASA-NETWORK-003": (r"CertificatePinner|certificatePinner|pin-set|publicKeyPinning",
                          "CertificatePinner pinner = new CertificatePinner.Builder().add(host, pin).build();",
                          "certificate pinning"),
    "AMASA-NETWORK-013": (r"setConnectTimeout|connectTimeout|setReadTimeout|readTimeout",
                          "connection.setConnectTimeout(10000);",
                          "network timeouts"),
    "AMASA-PLATFORM-014": (r"filterTouchesWhenObscured|setFilterTouchesWhenObscured",
                           'android:filterTouchesWhenObscured="true"',
                           "tapjacking protection"),
    "AMASA-CODE-014": (r"(?i)validateInput|sanitize|escapeInput|inputValidation|isValidInput",
                       "String clean = sanitize(userInput);",
                       "input validation/sanitisation"),
    "AMASA-RESILIENCE-001": (r"(?i)RootBeer|isRooted|checkRoot|/system/bin/su|magisk",
                             "boolean rooted = new RootBeer(context).isRooted();",
                             "root detection"),
    "AMASA-RESILIENCE-002": (r"isDebuggerConnected|Debug\.isDebugger|checkDebugger",
                             "boolean debugging = Debug.isDebuggerConnected();",
                             "debugger detection"),
    "AMASA-RESILIENCE-003": (r"(?i)isEmulator|goldfish|Build\.FINGERPRINT[^;]*generic|emulatorCheck",
                             "boolean emulator = isEmulator();",
                             "emulator detection"),
    "AMASA-RESILIENCE-004": (r"(?i)proguard|r8|obfuscat|minifyEnabled\s+true",
                             "minifyEnabled true // R8 obfuscation",
                             "code obfuscation configuration"),
    "AMASA-RESILIENCE-005": (r"(?i)verifySignature|GET_SIGNATURES|signatureHash|checkTamper|integrityCheck",
                             "boolean ok = verifySignature(context);",
                             "anti-tampering/signature verification"),
    "AMASA-RESILIENCE-006": (r"(?i)frida|xposed|checkHook|hookDetection",
                             "boolean hooked = checkFrida();",
                             "runtime hooking detection"),
    "AMASA-RESILIENCE-008": (r"(?i)PlayIntegrity|SafetyNet|attestation|serverVerif|verifyOnServer",
                             "IntegrityManager manager = IntegrityManagerFactory.create(context); // PlayIntegrity",
                             "server-side attestation"),
    "AMASA-PRIVACY-007": (r"(?i)consent|gdpr|privacyPolicyAccepted|requestConsent",
                          "if (userConsentGiven()) { startAnalytics(); }",
                          "privacy consent flow"),
}

# Backwards-compatible view + coverage accounting.
DETECTORS: dict[str, str] = {rid: pat for rid, (pat, _ex) in PRESENCE_DETECTORS.items()}
ALL_DETECTORS: dict[str, str] = {
    **DETECTORS,
    **{rid: pat for rid, (pat, _ex, _name) in ABSENCE_DETECTORS.items()},
}
_PRESENCE_COMPILED = {rid: re.compile(pat) for rid, (pat, _e) in PRESENCE_DETECTORS.items()}
_ABSENCE_COMPILED = {rid: re.compile(pat) for rid, (pat, _e, _n) in ABSENCE_DETECTORS.items()}
_TEXT_SUFFIXES = {".java", ".kt", ".smali", ".xml", ".txt", ".json", ".properties",
                  ".gradle", ".c", ".cpp", ".h"}
_MAX_FILES = 4000
_MAX_BYTES = 2_000_000


def detector_coverage() -> dict:
    """Prove every catalog rule has an active detector."""
    catalog_ids = {r.rule_id for r in get_catalog()}
    covered = set(ALL_DETECTORS)
    return {
        "catalog_rules": len(catalog_ids),
        "presence_detectors": len(PRESENCE_DETECTORS),
        "absence_detectors": len(ABSENCE_DETECTORS),
        "active_detectors": len(covered & catalog_ids),
        "rules_without_detector": sorted(catalog_ids - covered),
        "detectors_without_rule": sorted(covered - catalog_ids),
        "all_rules_active": catalog_ids == covered,
    }


def engine_available(engine: str) -> bool:
    binary = {"jadx": "jadx", "apktool": "apktool"}.get(engine)
    if binary:
        return shutil.which(binary) is not None
    try:
        import androguard  # noqa: F401
        return True
    except Exception:
        return False


def scan_artifact_tree(engine: str, root: str | Path, *, job_id: str,
                       apk_sha256: str, engine_version: str = "unknown",
                       raw_output_ref: str = "") -> tuple[list[EngineResult], dict]:
    """Normalize one engine's artifact tree into catalog result records.

    All 110 rules are actively evaluated when artifacts exist: presence
    detectors search for vulnerable patterns; absence detectors search
    for the corresponding security control.
    """
    started = time.monotonic()
    root = Path(root)
    catalog = get_catalog()
    coverage: dict = {"artifact_root": str(root), "exists": root.exists(),
                      "files_scanned": 0, **detector_coverage()}
    hits: dict[str, list[Evidence]] = {}
    control_seen: set[str] = set()
    if root.exists():
        files = [p for p in sorted(root.rglob("*"))
                 if p.is_file() and p.suffix.lower() in _TEXT_SUFFIXES][:_MAX_FILES]
        for path in files:
            try:
                text = path.read_bytes()[:_MAX_BYTES].decode("utf-8", "ignore")
            except OSError:
                continue
            coverage["files_scanned"] += 1
            rel = str(path.relative_to(root))
            for rule_id, pattern in _PRESENCE_COMPILED.items():
                for m in pattern.finditer(text):
                    line_no = text.count("\n", 0, m.start()) + 1
                    excerpt = text[m.start():m.start() + 120].split("\n")[0]
                    hits.setdefault(rule_id, []).append(Evidence(
                        reference=f"{rel}:{line_no}", location=rel,
                        excerpt=excerpt, kind="observed"))
                    break  # one evidence item per rule per file is enough
            for rule_id, pattern in _ABSENCE_COMPILED.items():
                if rule_id not in control_seen and pattern.search(text):
                    control_seen.add(rule_id)
    duration = round(time.monotonic() - started, 3)

    results: list[EngineResult] = []
    for rule in catalog:
        base = dict(job_id=job_id, apk_sha256=apk_sha256, engine=engine,
                    engine_version=engine_version, rule_id=rule.rule_id,
                    artifact_location=str(root), timestamp=utc_now_iso(),
                    duration_seconds=duration, raw_output_ref=raw_output_ref)
        if engine not in rule.applicable_engines:
            results.append(EngineResult(status=ResultStatus.NOT_APPLICABLE, **base))
        elif not root.exists() or coverage["files_scanned"] == 0:
            results.append(EngineResult(
                status=ResultStatus.NOT_EVALUATED,
                error=f"{engine} artifact directory unavailable or empty: {root}",
                **base))
        elif rule.rule_id in hits:
            results.append(EngineResult(
                status=ResultStatus.FOUND, evidence=hits[rule.rule_id][:5],
                confidence=0.8,
                explanation=f"Vulnerable pattern for '{rule.title}' observed in "
                            f"{engine} artifacts; analyst verification required.",
                **base))
        elif rule.rule_id in ABSENCE_DETECTORS and rule.rule_id not in control_seen:
            control_name = ABSENCE_DETECTORS[rule.rule_id][2]
            results.append(EngineResult(
                status=ResultStatus.FOUND,
                evidence=[Evidence(
                    reference=f"{root.name or 'artifacts'}:control-not-observed",
                    location=str(root),
                    excerpt=f"No {control_name} pattern observed in "
                            f"{coverage['files_scanned']} scanned artifact file(s).",
                    kind="inferred")],
                confidence=0.55,
                explanation=f"Missing-control indicator: {control_name} was not "
                            f"observed in {engine} artifacts. Inferred finding; "
                            "confirm the control is not implemented elsewhere.",
                **base))
        else:
            # Presence pattern absent, or absence-rule control observed:
            # the rule was actively evaluated and no finding was reported.
            results.append(EngineResult(status=ResultStatus.NOT_FOUND, **base))
    return results, coverage


def run_external_engine(engine: str, apk_path: str | Path, out_dir: str | Path,
                        timeout: int = 600) -> dict:
    """Optionally invoke JADX/Apktool if installed. Never fakes success."""
    if engine not in ENGINES:
        raise ValueError(f"Unknown engine {engine!r}")
    apk_path, out_dir = Path(apk_path), Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    if engine == "androguard":
        return {"engine": engine, "status": "not_invoked",
                "detail": "Androguard is a Python library; use scan_artifact_tree "
                          "on its exported artifacts or extend this adapter."}
    binary = shutil.which(engine) or next(
        (c for c in (f"/usr/local/bin/{engine}", f"/usr/bin/{engine}",
                     f"/bin/{engine}", f"/opt/{engine}/bin/{engine}")
         if Path(c).exists()), None)
    if binary is None:
        return {"engine": engine, "status": "unavailable",
                "detail": f"{engine} binary not found on PATH; rules must be "
                          "reported NOT_EVALUATED, not NOT_FOUND."}
    threads = os.environ.get("AMASA_JADX_THREADS", "2")
    cmd = ([binary, "-j", threads, "-d", str(out_dir), str(apk_path)] if engine == "jadx"
           else [binary, "d", "-f", "-o", str(out_dir), str(apk_path)])
    started = time.monotonic()
    try:
        env = dict(os.environ)
        # Railway service variables once pinned -Xmx256m and JADX OOM'd on
        # a real APK; the analyzer sets its own heap explicitly.
        env["JAVA_TOOL_OPTIONS"] = os.environ.get(
            "AMASA_JAVA_HEAP", "-Xmx1024m")
        env["PATH"] = env.get("PATH", "") + ":/usr/local/bin:/usr/bin:/bin"
        proc = subprocess.run(cmd, capture_output=True, text=True,
                              timeout=timeout, env=env)
        has_artifacts = any(out_dir.rglob("*"))
        return {"engine": engine,
                "status": ("completed" if proc.returncode == 0 else
                           "completed_partial" if has_artifacts
                           else "engine_error"),
                "returncode": proc.returncode,
                "duration_seconds": round(time.monotonic() - started, 3),
                "stdout_tail": proc.stdout[-2000:], "stderr_tail": proc.stderr[-2000:],
                "artifact_dir": str(out_dir)}
    except subprocess.TimeoutExpired:
        return {"engine": engine, "status": "engine_error",
                "detail": f"Timed out after {timeout}s"}
