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
import signal
import subprocess
import time
import zipfile
from pathlib import Path

from .catalog import detector_quality, get_catalog
from .models import ENGINES, EngineResult, Evidence, ResultStatus, utc_now_iso
from .system_requirements import find_tool

# rule_id -> (regex, vulnerable example that must match)
PRESENCE_DETECTORS: dict[str, tuple[str, str]] = {
    # STORAGE
    "AMASA-STORAGE-001": (r'(?i)(putString|getString)\s*\(\s*"(password|passwd|token|secret|api[_-]?key|session|pin)"',
                          'prefs.edit().putString("password", password).apply();'),
    "AMASA-STORAGE-002": (r"(?i)(create table|insert into)[^;]*(password|token|secret)",
                          "CREATE TABLE users(id INTEGER, password TEXT);"),
    "AMASA-STORAGE-003": (r'(?i)(getExternalStorage|/sdcard/)[^;\n]{0,120}(password|token|secret|private|backup|\.db\b|database)|(password|token|secret)[^;\n]{0,120}(getExternalStorage|/sdcard/)',
                          'File f = new File(Environment.getExternalStorageDirectory(), "token_backup.db");'),
    "AMASA-STORAGE-004": (r"MODE_WORLD_READABLE",
                          "openFileOutput(\"data\", Context.MODE_WORLD_READABLE);"),
    "AMASA-STORAGE-005": (r"MODE_WORLD_WRITEABLE",
                          "openFileOutput(\"data\", Context.MODE_WORLD_WRITEABLE);"),
    "AMASA-STORAGE-006": (r"android:allowBackup\s*=\s*\"true\"",
                          '<application android:allowBackup="true">'),
    "AMASA-STORAGE-007": (r"Log\.[dievw]\s*\([^)]*(?i:password|token|secret|api[_-]?key)",
                          'Log.d(TAG, "login password=" + password);'),
    "AMASA-STORAGE-008": (r'(?i)setPrimaryClip\s*\([^)]*(password|token|secret|otp)',
                          'clipboard.setPrimaryClip(ClipData.newPlainText("token", token));'),
    "AMASA-STORAGE-009": (r"getCacheDir\s*\(\s*\)[^;]*(?i:token|password|secret|session)",
                          'File f = new File(getCacheDir(), "session_token.txt");'),
    "AMASA-STORAGE-010": (r'(?i)createTempFile\s*\(\s*"(password|token|secret|private|export|backup)',
                          'File tmp = File.createTempFile("export", ".csv");'),
    "AMASA-STORAGE-011": (r"putExtra\s*\([^)]*(?i:password|token|secret)",
                          'intent.putExtra("auth_token", token);'),
    "AMASA-STORAGE-012": (r'(?i)(Realm\.getDefaultInstance|SQLiteOpenHelper|Room\.databaseBuilder)[^\n]{0,200}(password|token|secret|credential)|(password|token|secret)[^\n]{0,200}(Realm|SQLiteOpenHelper|databaseBuilder)',
                          'Realm realm = Realm.getDefaultInstance(); // stores password records'),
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
    "AMASA-CRYPTO-013": (r'(?i)(encrypt|decrypt|cipher)[^;\n]{0,80}Base64\.(encode|decode)|Base64\.(encode|decode)[^;\n]{0,80}(encrypt|decrypt)',
                          'String encrypted = Base64.encodeToString(data, Base64.DEFAULT); // encrypt'),
    "AMASA-CRYPTO-014": (r"AES/CBC",
                         'Cipher.getInstance("AES/CBC/PKCS5Padding");'),
    "AMASA-CRYPTO-015": (r"initialize\s*\(\s*(512|1024)\s*\)|secp192|prime192",
                         "keyPairGenerator.initialize(1024);"),
    # AUTH
    "AMASA-AUTH-001": (r'(FingerprintManager|BiometricPrompt)[^;\n]{0,160}\.authenticate\s*\(\s*\)',
                          'FingerprintManager fm biometricPrompt.authenticate();'),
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
    "AMASA-AUTH-013": (r'BIOMETRIC_WEAK[^;\n]{0,120}DEVICE_CREDENTIAL|DEVICE_CREDENTIAL[^;\n]{0,120}BIOMETRIC_WEAK',
                          'builder.setAllowedAuthenticators(BIOMETRIC_WEAK | DEVICE_CREDENTIAL);'),
    # NETWORK
    "AMASA-NETWORK-001": (r'http://(?!(schemas\.android\.com|www\.w3\.org|schemas\.openxmlformats\.org|ns\.adobe\.com|xmlpull\.org|apache\.org|example\.|localhost|127\.0\.0\.1|10\.0\.2\.2))[A-Za-z0-9.\-]+\.[A-Za-z]{2,}(/|"|\s|$)',
                          'String url = "http://api.example.org/login";'),
    "AMASA-NETWORK-002": (r"usesCleartextTraffic\s*=\s*\"true\"|cleartextTrafficPermitted\s*=\s*\"true\"",
                          '<application android:usesCleartextTraffic="true">'),
    "AMASA-NETWORK-004": (r'checkServerTrusted\s*\([^)]*\)\s*(throws[^{]*)?\{\s*\}',
                          'public void checkServerTrusted(X509Certificate[] chain, String authType) { }'),
    "AMASA-NETWORK-005": (r"ALLOW_ALL_HOSTNAME_VERIFIER|HostnameVerifier[^;]*return\s+true|verify\s*\([^)]*\)\s*\{\s*return\s+true",
                          "HttpsURLConnection.setDefaultHostnameVerifier(ALLOW_ALL_HOSTNAME_VERIFIER);"),
    "AMASA-NETWORK-006": (r"onReceivedSslError[^}]*\.proceed\s*\(\s*\)|handler\.proceed\s*\(\s*\)",
                          "public void onReceivedSslError(WebView v, SslErrorHandler handler, SslError e) { handler.proceed(); }"),
    "AMASA-NETWORK-007": (r"\"SSLv3\"|\"TLSv1\"|\"TLSv1\.1\"|SSLContext\.getInstance\(\s*\"TLSv1\"",
                          'SSLContext.getInstance("TLSv1");'),
    "AMASA-NETWORK-008": (r'onReceivedSslError[^}]{0,200}\.proceed\s*\(\s*\)|onReceivedSslError\s*\([^)]*\)\s*\{\s*\}',
                          'public void onReceivedSslError(WebView v, SslErrorHandler h, SslError e) { h.proceed(); }'),
    "AMASA-NETWORK-009": (r"certificates\s+src\s*=\s*\"user\"|<certificates[^>]*user",
                          '<trust-anchors><certificates src="user"/></trust-anchors>'),
    "AMASA-NETWORK-010": (r"Log\.[dievw]\s*\([^)]*(?i:authorization|cookie|bearer)",
                          'Log.d(TAG, "Authorization: Bearer " + token);'),
    "AMASA-NETWORK-011": (r"ws://[A-Za-z0-9.\-]+",
                          'WebSocket ws = new WebSocket("ws://chat.example.com/socket");'),
    "AMASA-NETWORK-012": (r"https?://(staging|dev|test|qa)[.\-]|https?://(10\.\d+\.\d+\.\d+|192\.168\.\d+\.\d+)",
                          'String baseUrl = "https://staging-api.example.com";'),
    "AMASA-NETWORK-014": (r'AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z\-_]{20,}|(?i:aws_secret|private[_-]?key|client[_-]?secret)\s*[:=]\s*"(?!(your|example|test|placeholder|xxx|changeme))[A-Za-z0-9\-_]{16,}"',
                          'String aws_secret = "wJalrXUtnFEMIK7MDENGbPxRfiCYEXAMPLEKEY";'),
    "AMASA-NETWORK-015": (r"SSL_RSA_WITH|TLS_RSA_WITH|_RC4_|DES_CBC|NULL_SHA|EXPORT_WITH",
                          'String[] suites = {"TLS_RSA_WITH_RC4_128_SHA"};'),
    "AMASA-NETWORK-016": (r"LOAD_CACHE_ELSE_NETWORK|setCacheMode\s*\([^)]*CACHE",
                          "webView.getSettings().setCacheMode(WebSettings.LOAD_CACHE_ELSE_NETWORK);"),
    # PLATFORM
    # Exported activity, but NOT the launcher activity: a launcher must be
    # exported for Android to start it, so flagging it HIGH is a false
    # positive on every normal app. The pattern itself only matches the
    # opening tag (bounded, linear); scan_artifact_tree applies the
    # LAUNCHER-block guard via _platform_001_match(). The old tempered
    # lookahead regex was quadratic on large manifests with many
    # <activity> elements and no exported="true".
    "AMASA-PLATFORM-001": (r'<activity\s[^>]{0,4000}?android:exported\s*=\s*"true"',
                           '<activity android:name=".SettingsActivity" android:exported="true"></activity>'),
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
    "AMASA-CODE-002": (r'Runtime\.getRuntime\(\)\.exec\s*\([^)]*(\+|input|command|cmd|extra|intent|user)|new\s+ProcessBuilder\s*\([^)]*(\+|input|command|extra|intent)',
                          'Runtime.getRuntime().exec(command);'),
    "AMASA-CODE-003": (r"new File\s*\([^)]*,\s*(filename|fileName|path|input|name)\s*\)|FileInputStream\s*\([^)]*\+",
                       "File file = new File(baseDir, filename);"),
    "AMASA-CODE-004": (r'ObjectInputStream[^\n]{0,160}readObject\s*\(|readObject\s*\([^)]*\)[^;\n]{0,80}(?i:input|stream|socket|extra)',
                          'ObjectInputStream ois = new ObjectInputStream(input); Object o = ois.readObject();'),
    "AMASA-CODE-005": (r'(DexClassLoader|PathClassLoader)\s*\([^)]*(https?://|getExternal|/sdcard/|download|extra|intent)',
                          'DexClassLoader loader = new DexClassLoader(downloadPath, dir, null, parent);'),
    "AMASA-CODE-006": (r"Class\.forName\s*\([^)]*(input|intent|extra|className)",
                       "Class<?> clazz = Class.forName(className);"),
    "AMASA-CODE-007": (r'(DocumentBuilderFactory|SAXParserFactory|XMLReaderFactory)[^\n]{0,200}\.parse\s*\(',
                          'DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance(); factory.newDocumentBuilder().parse(input);'),
    "AMASA-CODE-008": (r'ZipInputStream[^\n]{0,240}(getName\s*\(\s*\)[^\n]{0,120}new File|new File[^\n]{0,120}getName)',
                          'ZipInputStream zis = new ZipInputStream(input); File out = new File(dir, entry.getName());'),
    "AMASA-CODE-009": (r"Log\.[dievw]\s*\([^)]*\+\s*(userInput|input|intent)",
                       'Log.d(TAG, "input: " + userInput);'),
    "AMASA-CODE-010": (r"Pattern\.compile\s*\(\s*\"[^\"]*(\(\.\+\)\+|\(\.\*\)\+|\([^)]*\+\)\+)",
                       'Pattern.compile("(a+)+$");'),
    "AMASA-CODE-011": (r"\bstrcpy\s*\(|\bgets\s*\(|\bsprintf\s*\(",
                       "strcpy(buffer, user_input);"),
    "AMASA-CODE-012": (r'https?://[^"\s]+/(debug|test|staging)/|test[_-]?endpoint\s*[:=]',
                          'String url = "https://api.example.org/debug/users";'),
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
    "AMASA-PRIVACY-002": (r'requestLocationUpdates\s*\([^)]*,\s*0\s*,\s*0|getLastKnownLocation[^;\n]{0,120}(?i:analytics|logEvent|upload|http)',
                          'locationManager.requestLocationUpdates(provider, 0, 0, listener);'),
    "AMASA-PRIVACY-003": (r'(content://sms|ContactsContract)[^\n]{0,160}(?i:upload|analytics|http|logEvent|send)',
                          'Cursor c = resolver.query(ContactsContract.Contacts.CONTENT_URI, null, null, null, null); uploadContacts(c);'),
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
_MAX_FILES = 6000
_MAX_BYTES = 1_000_000

# --- Audit 2026-12-27: context guards -------------------------------------
# Library code is not the app's vulnerability. JADX/apktool trees are
# package directories, so known library trees are skipped unless the app
# itself lives under that prefix (e.g. Facebook's own com/facebook code).
_LIBRARY_PREFIXES = (
    "androidx/", "android/support/", "com/google/", "kotlin/", "kotlinx/",
    "okhttp3/", "okio/", "retrofit2/", "org/apache/", "org/json/",
    "com/squareup/", "io/reactivex/", "org/jetbrains/", "java/", "javax/",
    "smali/androidx/", "smali/com/google/", "smali/kotlin/",
    "smali/okhttp3/", "smali/org/apache/",
)

# Absence (missing-control) rules only apply when the relevant feature
# exists in the app. No login -> no password-policy finding. No sensitive
# data -> no root-detection finding. Feature regex is searched over the
# whole artifact tree; if absent the rule is NOT_APPLICABLE, not FOUND.
_FEATURE_GATES: dict[str, str] = {
    "AMASA-AUTH-002": r"(?i)token|session|bearer",
    "AMASA-AUTH-004": r"(?i)password|sign.?in|log.?in",
    "AMASA-AUTH-007": r"(?i)payment|transfer|biometric|password|pin\b|checkout|wallet",
    "AMASA-NETWORK-003": r"https://|OkHttp|Retrofit|HttpsURLConnection",
    "AMASA-NETWORK-013": r"OkHttp|Retrofit|HttpURLConnection|URLConnection",
    "AMASA-STORAGE-014": r"(?i)password|pin\b|otp|bank|payment|login|secret|token",
    "AMASA-PLATFORM-014": r"(?i)password|pin\b|payment|login|otp",
    "AMASA-CODE-014": r"getIntent|getQueryParameter|EditText|getStringExtra|deep.?link",
    "AMASA-PRIVACY-007": r"(?i)analytics|advertising|tracking|firebase|appsflyer|mixpanel",
}
_SENSITIVE_APP = r"(?i)password|token|bank|payment|wallet|login|secret|credential"
for _rid in ("AMASA-RESILIENCE-001", "AMASA-RESILIENCE-002",
             "AMASA-RESILIENCE-003", "AMASA-RESILIENCE-004",
             "AMASA-RESILIENCE-005", "AMASA-RESILIENCE-006",
             "AMASA-RESILIENCE-008"):
    _FEATURE_GATES[_rid] = _SENSITIVE_APP
_FEATURE_COMPILED = {rid: re.compile(pat) for rid, pat in _FEATURE_GATES.items()}

# File-level negative guards: pattern present BUT hardening also present
# in the same file -> not a finding (e.g. XML parser with XXE disabled,
# CBC with HMAC, Realm with encryption key).
_NEGATIVE_GUARDS: dict[str, str] = {
    "AMASA-CODE-007": r"disallow-doctype-decl|setFeature\s*\([^)]*(external|disallow)|setExpandEntityReferences\s*\(\s*false",
    "AMASA-CRYPTO-014": r"Hmac|Mac\.getInstance|AES/GCM",
    "AMASA-STORAGE-012": r"encryptionKey|SQLCipher|SupportFactory|EncryptedFile",
    "AMASA-NETWORK-004": r"CertificatePinner|checkServerTrusted[^}]*throw",
}
_NEGATIVE_COMPILED = {rid: re.compile(pat) for rid, pat in _NEGATIVE_GUARDS.items()}

_QUALITY_CONFIDENCE = {"strong": 0.8, "weak": 0.5, "useless": 0.3}
_QUALITY_ABSENCE_CONFIDENCE = {"strong": 0.55, "weak": 0.45, "useless": 0.3}


def _is_library_path(rel: str, app_package: str) -> bool:
    rel_norm = rel.replace("\\", "/").lower()
    app_path = (app_package or "").replace(".", "/").lower()
    for prefix in _LIBRARY_PREFIXES:
        if rel_norm.startswith(prefix) or f"/{prefix}" in rel_norm:
            if app_path and (rel_norm.startswith(app_path)
                             or f"/{app_path}" in rel_norm):
                return False
            return True
    return False


_EXPORTED_TRUE = re.compile(r'android:exported\s*=\s*"true"')
_MAX_ACTIVITY_TAGS = 10_000
_MAX_ACTIVITY_TAG_CHARS = 4_000
_MAX_ACTIVITY_BLOCK_CHARS = 20_000


def _platform_001_match(text: str) -> tuple[int, str] | None:
    """First exported non-launcher <activity>, as (offset, excerpt).

    Linear bounded scan (str.find, capped tag/block sizes and tag
    count) replacing the old quadratic tempered-lookahead regex.
    <activity-alias> is not an <activity> and is not flagged here.
    """
    pos = 0
    examined = 0
    while examined < _MAX_ACTIVITY_TAGS:
        start = text.find("<activity", pos)
        if start < 0:
            return None
        after = start + len("<activity")
        if after < len(text) and text[after] not in " \t\r\n/>":
            pos = after  # e.g. <activity-alias ...>
            continue
        examined += 1
        end = text.find(">", start, start + _MAX_ACTIVITY_TAG_CHARS + 1)
        if end < 0:
            pos = after  # malformed/huge tag: skip, never scan unbounded
            continue
        tag = text[start:end + 1]
        pos = end + 1
        if not _EXPORTED_TRUE.search(tag):
            continue
        if tag.rstrip().endswith("/>"):
            return start, tag  # self-closing: no LAUNCHER child possible
        close = text.find("</activity>", end,
                          end + _MAX_ACTIVITY_BLOCK_CHARS)
        next_activity = text.find("<activity", end,
                                  end + _MAX_ACTIVITY_BLOCK_CHARS)
        block_end = end + _MAX_ACTIVITY_BLOCK_CHARS
        if close >= 0:
            block_end = min(block_end, close)
        elif next_activity >= 0:
            block_end = min(block_end, next_activity)
        if "android.intent.category.LAUNCHER" in text[start:block_end]:
            continue  # launcher must be exported; not a finding
        return start, tag
    return None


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
        "by_detector_quality": {
            q: sum(1 for rid in catalog_ids if detector_quality(rid) == q)
            for q in ("strong", "weak", "useless")},
    }


def engine_available(engine: str) -> bool:
    binary = {"jadx": "jadx", "apktool": "apktool"}.get(engine)
    if binary:
        # Repo-local AMASA/tools first, then PATH (see system_requirements).
        return find_tool(binary) is not None
    try:
        import androguard  # noqa: F401
        return True
    except Exception:
        return False


def scan_artifact_tree(engine: str, root: str | Path, *, job_id: str,
                       apk_sha256: str, engine_version: str = "unknown",
                       raw_output_ref: str = "",
                       app_package: str = "",
                       deadline_seconds: float | None = None,
                       incomplete_reason: str = ""
                       ) -> tuple[list[EngineResult], dict]:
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
    feature_seen: set[str] = set()
    coverage["library_files_skipped"] = 0
    coverage["files_total_text"] = 0
    coverage["files_eligible"] = 0
    coverage["files_truncated"] = 0
    coverage["truncated"] = False
    coverage["truncation_warning"] = ""
    coverage["timed_out"] = False
    coverage["scan_incomplete"] = False
    coverage["deadline_seconds"] = deadline_seconds
    coverage["files_byte_capped"] = 0
    coverage["byte_capped_files"] = []
    coverage["files_read_errors"] = 0
    coverage["incomplete_reason"] = incomplete_reason or ""
    if incomplete_reason:
        # Caller knows artifacts are partial before scanning starts
        # (e.g. Androguard strings capped, a >64 MB dex skipped):
        # absence rules must be NOT_EVALUATED, never FOUND/NOT_FOUND
        # judged on a tree known to be incomplete.
        coverage["truncated"] = True
        coverage["scan_incomplete"] = True
        coverage["truncation_warning"] = incomplete_reason
    if root.exists():
        # Library exclusion BEFORE the file limit (issue 1, 2026-12-28):
        # previously the first 4000 files were taken and libraries were
        # skipped afterwards, so on large apps (AndroGoat: 0 of 67 app
        # Java files reached) the app's own code was never scanned yet
        # rules still reported NOT_FOUND. Now: drop library trees first,
        # put the app's own package first, then apply the limit, and
        # record an explicit truncation warning when it bites.
        all_files = [p for p in sorted(root.rglob("*"))
                     if p.is_file() and p.suffix.lower() in _TEXT_SUFFIXES]
        coverage["files_total_text"] = len(all_files)
        eligible = []
        for path in all_files:
            rel = str(path.relative_to(root))
            if _is_library_path(rel, app_package):
                coverage["library_files_skipped"] += 1
            else:
                eligible.append(path)
        app_path = (app_package or "").replace(".", "/").lower()

        def _priority(p: Path) -> tuple:
            rel = str(p.relative_to(root)).replace("\\", "/").lower()
            # Manifest + resources first (they carry many apktool rules
            # and are small), then the app's own package, then the rest.
            # On a partial tree this guarantees the highest-value files
            # are scanned before any deadline (GB WhatsApp 2026-12-29:
            # 90k smali files, only hits counted as evaluated).
            if rel.endswith("androidmanifest.xml") or \
                    rel.endswith(".strings.txt"):
                tier = 0
            elif app_path and app_path in rel:
                tier = 1
            elif "/res/" in rel or rel.startswith("res/"):
                tier = 3  # resource XML: few patterns, many files
            else:
                tier = 2
            return (tier, str(p))

        eligible.sort(key=_priority)
        coverage["files_eligible"] = len(eligible)
        files = eligible[:_MAX_FILES]
        if len(eligible) > _MAX_FILES:
            coverage["truncated"] = True
            # A truncated tree cannot judge missing-control rules:
            # the control may be in an unscanned file.
            coverage["scan_incomplete"] = True
            coverage["files_truncated"] = len(eligible) - _MAX_FILES
            warning = (
                f"TRUNCATED: {coverage['files_truncated']} eligible file(s) "
                f"were not scanned ({engine} limit {_MAX_FILES} files after "
                f"excluding {coverage['library_files_skipped']} library "
                "files; app-package files were scanned first). "
                "Missing-control rules are NOT_EVALUATED; NOT_FOUND "
                "results may miss patterns in unscanned files.")
            coverage["truncation_warning"] = (
                f"{coverage['truncation_warning']} {warning}".strip())
        # Deadline counts rule-scanning time, not directory listing
        # (listing a 90k-file apktool tree alone can eat the budget
        # and leave zero files scanned -> everything NOT_EVALUATED).
        scan_started = time.monotonic()
        for path in files:
            if (deadline_seconds is not None
                    and coverage["files_scanned"] > 0
                    and time.monotonic() - scan_started > deadline_seconds):
                # Bounded scan: stop and report honestly. Rules with no
                # hit become NOT_EVALUATED below, never NOT_FOUND, and
                # absence rules do not fire on a partial tree.
                coverage["timed_out"] = True
                coverage["scan_incomplete"] = True
                coverage["truncated"] = True
                coverage["files_truncated"] = max(
                    coverage["files_truncated"],
                    len(files) - coverage["files_scanned"])
                warning = (
                    f"TIMEOUT: {engine} rule scanning stopped after "
                    f"{deadline_seconds:.0f}s "
                    f"({coverage['files_scanned']}/{len(files)} files). "
                    "Missing-control rules are NOT_EVALUATED, not "
                    "NOT_FOUND.")
                if warning not in coverage["truncation_warning"]:
                    coverage["truncation_warning"] = (
                        f"{coverage['truncation_warning']} {warning}".strip())
                break
            rel = str(path.relative_to(root))
            try:
                # Read at most cap+1 bytes: never load a huge artifact
                # file whole just to slice it, and detect byte-capping
                # so absence rules are not judged on a partial file.
                with path.open("rb") as fh:
                    raw = fh.read(_MAX_BYTES + 1)
            except OSError:
                coverage["files_read_errors"] += 1
                coverage["scan_incomplete"] = True
                coverage["truncated"] = True
                continue
            if len(raw) > _MAX_BYTES:
                coverage["files_byte_capped"] += 1
                if len(coverage["byte_capped_files"]) < 20:
                    coverage["byte_capped_files"].append(rel)
                coverage["scan_incomplete"] = True
                coverage["truncated"] = True
                raw = raw[:_MAX_BYTES]
            text = raw.decode("utf-8", "ignore")
            coverage["files_scanned"] += 1
            for rule_id, pattern in _FEATURE_COMPILED.items():
                if rule_id not in feature_seen and pattern.search(text):
                    feature_seen.add(rule_id)
            for rule_id, pattern in _PRESENCE_COMPILED.items():
                if len(hits.get(rule_id, ())) >= 5:
                    continue  # evidence cap reached; save the regex time
                guard = _NEGATIVE_COMPILED.get(rule_id)
                if guard is not None and guard.search(text):
                    continue
                if rule_id == "AMASA-PLATFORM-001":
                    # Bounded linear matcher + LAUNCHER guard; the
                    # generic regex must not run on large manifests.
                    found = _platform_001_match(text)
                    matches = [found] if found else []
                else:
                    matches = [(m.start(),
                                text[m.start():m.start() + 120]
                                .split("\n")[0])
                               for m in pattern.finditer(text)]
                for start, excerpt in matches:
                    line_no = text.count("\n", 0, start) + 1
                    hits.setdefault(rule_id, []).append(Evidence(
                        reference=f"{rel}:{line_no}", location=rel,
                        excerpt=excerpt[:120], kind="observed"))
                    break  # one evidence item per rule per file is enough
            for rule_id, pattern in _ABSENCE_COMPILED.items():
                if rule_id not in control_seen and pattern.search(text):
                    control_seen.add(rule_id)
    extra_warnings = []
    if coverage["files_byte_capped"]:
        extra_warnings.append(
            f"BYTE-CAPPED: {coverage['files_byte_capped']} file(s) "
            f"exceeded the {_MAX_BYTES}-byte per-file scan cap "
            f"({', '.join(coverage['byte_capped_files'][:5])}); only "
            "the first part was scanned. Missing-control rules are "
            "NOT_EVALUATED.")
    if coverage["files_read_errors"]:
        extra_warnings.append(
            f"READ ERRORS: {coverage['files_read_errors']} artifact "
            "file(s) could not be read. Missing-control rules are "
            "NOT_EVALUATED.")
    for warning in extra_warnings:
        if warning not in coverage["truncation_warning"]:
            coverage["truncation_warning"] = (
                f"{coverage['truncation_warning']} {warning}".strip())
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
            quality = detector_quality(rule.rule_id)
            results.append(EngineResult(
                status=ResultStatus.FOUND, evidence=hits[rule.rule_id][:5],
                confidence=_QUALITY_CONFIDENCE[quality],
                explanation=f"Vulnerable pattern for '{rule.title}' observed in "
                            f"{engine} artifacts (detector quality: {quality}); "
                            "analyst verification required.",
                **base))
        elif (coverage["scan_incomplete"]
              and rule.rule_id in ABSENCE_DETECTORS
              and rule.rule_id not in control_seen):
            # Partial tree (timeout, file-limit truncation, a
            # byte-capped file, read errors, or caller-flagged
            # incomplete artifacts): a missing-control rule cannot
            # be judged -- the control may live in unscanned files
            # or beyond a byte cap. This branch precedes the feature
            # gate, so a truncated tree also cannot claim
            # NOT_APPLICABLE from a feature it never got to see.
            # Presence rules
            # below ARE evaluated on the artifacts actually scanned
            # (pattern searched, not seen -> NOT_FOUND with the
            # truncation warning on the job), instead of the old
            # behaviour where a 90k-file apktool tree reported only
            # its 11 hits as evaluated and 47 rules NOT_EVALUATED.
            results.append(EngineResult(
                status=ResultStatus.NOT_EVALUATED,
                error=(f"{engine} artifacts were partial "
                       f"({coverage['files_scanned']} files scanned); "
                       "missing-control rule could not be judged."),
                **base))
        elif (rule.rule_id in ABSENCE_DETECTORS
              and rule.rule_id in _FEATURE_GATES
              and rule.rule_id not in feature_seen):
            # Relevant feature not present in this app: the missing
            # control is not a finding (e.g. root detection in a
            # flashlight app, password policy with no login).
            results.append(EngineResult(
                status=ResultStatus.NOT_APPLICABLE,
                explanation="Relevant feature not observed in this app; "
                            "missing-control rule does not apply.",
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
                confidence=_QUALITY_ABSENCE_CONFIDENCE[detector_quality(rule.rule_id)],
                explanation=f"Missing-control indicator: {control_name} was not "
                            f"observed in {engine} artifacts. Inferred finding; "
                            "confirm the control is not implemented elsewhere.",
                **base))
        else:
            # Presence pattern absent, or absence-rule control observed:
            # the rule was actively evaluated and no finding was reported.
            note = ""
            if coverage["scan_incomplete"] or coverage["truncated"]:
                note = (f"Evaluated on partial {engine} artifacts "
                        f"({coverage['files_scanned']} files scanned); "
                        "pattern not observed in scanned files -- see "
                        "truncation warning.")
            results.append(EngineResult(status=ResultStatus.NOT_FOUND,
                                        explanation=note, **base))
    return results, coverage


def _kill_process_tree(proc: subprocess.Popen) -> None:
    """Kill an engine process and its children (Java under cmd.exe)."""
    try:
        if os.name == "nt":
            subprocess.run(
                ["taskkill", "/PID", str(proc.pid), "/T", "/F"],
                capture_output=True, timeout=15)
        else:
            os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
    except Exception:
        try:
            proc.kill()
        except Exception:
            pass


def _engine_cmd(binary: str, args: list[str]) -> list[str]:
    suffix = Path(binary).suffix.lower()
    if suffix == ".jar":
        # Bare apktool.jar dropped in tools/: run it with Java directly.
        return [find_tool("java") or "java", "-jar", binary, *args]
    if suffix in (".bat", ".cmd"):
        # Windows batch wrappers need cmd.exe; CreateProcess cannot run
        # a .bat directly.
        return [os.environ.get("COMSPEC", "cmd.exe"), "/c", binary, *args]
    return [binary, *args]


def _build_engine_env(binary: str, heap_mb: int | None = None,
                      base_env: dict | None = None,
                      os_name: str | None = None) -> dict:
    """Environment for an engine subprocess.

    PATH is joined with the platform separator and the POSIX
    fallback dirs are appended ONLY on POSIX: on Windows the old
    ``+ ":/usr/local/bin:..."`` corrupted PATH (colon is the drive
    separator there, entries are ';'-separated).
    """
    env = dict(os.environ if base_env is None else base_env)
    name = os.name if os_name is None else os_name
    try:
        heap = int(heap_mb) if heap_mb else 0
    except (TypeError, ValueError):
        heap = 0
    env["JAVA_TOOL_OPTIONS"] = env.get("AMASA_JAVA_HEAP") or (
        f"-Xmx{heap}m" if heap > 0 else "-Xmx512m")
    sep = ";" if name == "nt" else os.pathsep
    parts = [str(Path(binary).parent)]
    if env.get("PATH"):
        parts.append(env["PATH"])
    if name != "nt":
        for extra in ("/usr/local/bin", "/usr/bin", "/bin"):
            if extra not in sep.join(parts).split(sep):
                parts.append(extra)
    env["PATH"] = sep.join(p for p in parts if p)
    return env


def _run_engine_cmd(cmd: list[str], env: dict, timeout: float) -> dict:
    """Run one engine command bounded; kill the whole tree on timeout."""
    try:
        timeout = float(timeout)
    except (TypeError, ValueError):
        timeout = 600.0
    if timeout != timeout or timeout in (float("inf"), float("-inf")) \
            or timeout <= 0:
        timeout = 600.0
    started = time.monotonic()
    popen_kwargs: dict = {}
    if os.name == "nt":
        popen_kwargs["creationflags"] = getattr(
            subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
    else:
        popen_kwargs["start_new_session"] = True
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, text=True,
                            env=env, **popen_kwargs)
    try:
        # Respect the caller's remaining budget exactly (the old
        # max(5, timeout) silently overran a nearly-spent budget).
        stdout, stderr = proc.communicate(timeout=max(0.1, timeout))
        return {"returncode": proc.returncode, "timed_out": False,
                "stdout": stdout or "", "stderr": stderr or "",
                "duration": round(time.monotonic() - started, 3)}
    except subprocess.TimeoutExpired:
        _kill_process_tree(proc)
        try:
            stdout, stderr = proc.communicate(timeout=10)
        except Exception:
            stdout, stderr = "", ""
        return {"returncode": None, "timed_out": True,
                "stdout": stdout or "", "stderr": stderr or "",
                "duration": round(time.monotonic() - started, 3)}


def _run_with_arg_fallback(binary: str, args: list[str],
                           fallback_args: list[str], env: dict,
                           timeout: float, out_dir: Path,
                           state: dict) -> dict:
    """Retry once with minimal args if this engine version rejects
    the faster flags (older jadx/apktool on a user PC must not turn
    into 0 evaluated rules)."""
    if state.get("fallback"):
        return _run_engine_cmd(_engine_cmd(binary, fallback_args),
                               env, timeout)
    started = time.monotonic()
    run = _run_engine_cmd(_engine_cmd(binary, args), env, timeout)
    blob = (run["stderr"] + run["stdout"]).lower()
    no_artifacts = not any(p.is_file() for p in out_dir.rglob("*")) \
        if out_dir.exists() else True
    if (run["returncode"] not in (0, None)
            and ("unrecognized" in blob or "unknown option" in blob
                 or "no such option" in blob or "unknown argument" in blob
                 or "invalid option" in blob or no_artifacts)):
        state["fallback"] = True
        # Retry only with the time REMAINING in this budget: giving
        # the fallback a fresh full timeout doubled the engine's
        # wall-clock allowance and broke the total scan budget.
        remaining = timeout - (time.monotonic() - started)
        if remaining < 0.5:
            run = dict(run)
            run["fallback_skipped_no_time"] = True
            return run
        return _run_engine_cmd(_engine_cmd(binary, fallback_args),
                               env, remaining)
    return run


def _dex_entries(apk_path: Path) -> list[tuple[str, int]]:
    """Root classes*.dex entries (name, size), classes.dex first."""
    try:
        with zipfile.ZipFile(apk_path) as zf:
            dex = [(i.filename, i.file_size) for i in zf.infolist()
                   if "/" not in i.filename
                   and re.fullmatch(r"classes\d*\.dex", i.filename)]
    except Exception:
        return []

    def _key(item):
        name = item[0]
        num = name[len("classes"):-len(".dex")]
        return int(num) if num.isdigit() else 1

    return sorted(dex, key=_key)


def jadx_args(out_dir: Path, input_path: Path, threads: int,
              simple: bool) -> list[str]:
    args = ["-j", str(threads), "--no-res", "--no-debug-info",
            "--comments-level", "none", "--log-level", "error"]
    if simple:
        # Large APK / low heap: simplified linear output is far
        # cheaper than full restructuring and still carries every
        # pattern the detectors search for.
        args += ["-m", "simple", "--no-inline-anonymous",
                 "--no-inline-methods", "--no-move-inner-classes",
                 "--rename-flags", "none"]
    return [*args, "-d", str(out_dir), str(input_path)]


def apktool_args(out_dir: Path, apk_path: Path, heap_mb: int | None) -> list[str]:
    # -j1 on a small heap: apktool's default parallel jobs OOM'd at
    # 448 MB on GB WhatsApp (verified 2026-12-29). --no-debug-info
    # shrinks smali, --no-assets/--only-main-classes skip work no
    # detector reads. Manifest+res are written before smali, so a
    # timeout still leaves the highest-value artifacts.
    jobs = "1" if (heap_mb or 0) < 1024 else "2"
    # Cloud scan sets AMASA_APKTOOL_JOBS from nproc so Apktool also
    # uses the runner's processors alongside JADX's threads.
    try:
        jobs_override = int(os.environ.get("AMASA_APKTOOL_JOBS") or 0)
    except ValueError:
        jobs_override = 0
    if jobs_override >= 1:
        jobs = str(min(16, jobs_override))
    return ["d", "-f", "-j", jobs, "-b", "--no-assets",
            "--only-main-classes", "-o", str(out_dir), str(apk_path)]


def run_external_engine(engine: str, apk_path: str | Path, out_dir: str | Path,
                        timeout: int = 600, heap_mb: int | None = None,
                        threads: int | None = None) -> dict:
    """Optionally invoke JADX/Apktool if installed. Never fakes success.

    Large multi-dex APKs are decompiled by JADX one dex at a time:
    whole-APK JADX on a 164 MB / 16-dex GB WhatsApp with an 896 MB
    heap produced ZERO files before OOM/timeout (0/102 rules), while
    per-dex runs write sources dex by dex, so even a timeout leaves
    evaluated artifacts.
    """
    if engine not in ENGINES:
        raise ValueError(f"Unknown engine {engine!r}")
    apk_path, out_dir = Path(apk_path), Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    if engine == "androguard":
        return {"engine": engine, "status": "not_invoked",
                "detail": "Androguard is a Python library; use scan_artifact_tree "
                          "on its exported artifacts or extend this adapter."}
    binary = find_tool(engine)
    if binary is None:
        return {"engine": engine, "status": "unavailable",
                "detail": f"{engine} binary not found in repo-local tools/ "
                          "or on PATH; rules must be reported "
                          "NOT_EVALUATED, not NOT_FOUND."}
    started = time.monotonic()
    try:
        timeout = float(timeout)
    except (TypeError, ValueError):
        timeout = 600.0
    if timeout != timeout or timeout in (float("inf"), float("-inf")) \
            or timeout <= 0:
        timeout = 600.0
    env = _build_engine_env(binary, heap_mb)

    def _has_artifacts() -> bool:
        try:
            return any(p.is_file() for p in out_dir.rglob("*"))
        except OSError:
            return False

    failed_dex: list[str] = []
    skipped_dex: list[str] = []
    dex_done = 0
    dex_total = 0
    try:
        if engine == "apktool":
            run = _run_with_arg_fallback(
                binary, apktool_args(out_dir, apk_path, heap_mb),
                ["d", "-f", "-o", str(out_dir), str(apk_path)],
                env, timeout, out_dir, {})
            runs = [run]
            detail_extra = ""
        else:
            try:
                jadx_threads = int(
                    threads or os.environ.get("AMASA_JADX_THREADS", "4"))
            except (TypeError, ValueError):
                jadx_threads = 4
            jadx_threads = max(1, min(64, jadx_threads))
            dex = _dex_entries(apk_path)
            dex_total_mb = sum(s for _n, s in dex) / 1048576
            apk_mb = (apk_path.stat().st_size / 1048576
                      if apk_path.exists() else 0)
            simple = bool((heap_mb or 0) < 1536 or apk_mb > 60)
            runs = []
            detail_extra = ""
            arg_state: dict = {}
            if len(dex) > 1 and (apk_mb > 60 or dex_total_mb > 40):
                # Per-dex mode: extract dex inputs beside the artifact
                # tree (never inside it, so they are not scanned).
                dex_total = len(dex)
                dex_dir = out_dir.parent / f"{out_dir.name}_dex_inputs"
                dex_dir.mkdir(parents=True, exist_ok=True)
                with zipfile.ZipFile(apk_path) as zf:
                    for name, _size in dex:
                        target = dex_dir / name
                        if not target.exists():
                            # Stream to disk; a dex can be tens of MB.
                            with zf.open(name) as src, \
                                    target.open("wb") as dst:
                                shutil.copyfileobj(src, dst, 1024 * 1024)
                timed_out_dex = ""
                for index, (name, _size) in enumerate(dex):
                    remaining = timeout - (time.monotonic() - started)
                    if remaining < 15:
                        skipped_dex = [n for n, _s in dex[index:]]
                        break
                    stem = Path(name).stem
                    run = _run_with_arg_fallback(
                        binary,
                        jadx_args(out_dir / stem, dex_dir / name,
                                  jadx_threads, simple),
                        ["-j", str(jadx_threads), "--no-res",
                         "--no-debug-info", "-d", str(out_dir / stem),
                         str(dex_dir / name)],
                        env, remaining, out_dir / stem, arg_state)
                    runs.append(run)
                    if run["timed_out"]:
                        timed_out_dex = name
                        skipped_dex = [n for n, _s in dex[index + 1:]]
                        break
                    if run["returncode"] != 0:
                        # A failed dex is partial coverage, never
                        # silently counted as decompiled just because
                        # a later dex exited 0.
                        failed_dex.append(name)
                        continue
                    dex_done += 1
                if dex_done == dex_total and not failed_dex \
                        and not skipped_dex and not timed_out_dex:
                    detail_extra = (f"JADX per-dex: all {dex_total} dex "
                                    "files decompiled.")
                else:
                    parts = [f"JADX per-dex: {dex_done}/{dex_total} dex "
                             "files decompiled"]
                    if failed_dex:
                        parts.append("failed dex: "
                                     + ", ".join(failed_dex))
                    if timed_out_dex:
                        parts.append(f"timed out on {timed_out_dex}")
                    if skipped_dex:
                        parts.append("not attempted before the time "
                                     "limit: " + ", ".join(skipped_dex))
                    detail_extra = ("; ".join(parts)
                                    + "; partial sources scanned.")
                shutil.rmtree(dex_dir, ignore_errors=True)
            else:
                runs = [_run_with_arg_fallback(
                    binary,
                    jadx_args(out_dir, apk_path, jadx_threads, simple),
                    ["-j", str(jadx_threads), "--no-res",
                     "--no-debug-info", "-d", str(out_dir),
                     str(apk_path)],
                    env, timeout, out_dir, arg_state)]
        stdout = "".join(r["stdout"] for r in runs)
        stderr = "".join(r["stderr"] for r in runs)
        timed_out = any(r["timed_out"] for r in runs)
        oom = "OutOfMemoryError" in stderr
        rc = runs[-1]["returncode"] if runs else None
        has = _has_artifacts()
        oom_note = (" (Java OutOfMemoryError: heap too small for "
                    "this APK)" if oom else "")
        if not has:
            # Zero artifacts is never "completed", even on exit 0:
            # there is nothing to evaluate, so rules are
            # NOT_EVALUATED, not NOT_FOUND.
            status = "engine_error"
            if timed_out:
                detail = (f"Timed out after {timeout:g}s; "
                          "no artifacts produced, rules are "
                          "NOT_EVALUATED.")
                if detail_extra:
                    detail = f"{detail_extra} {detail}"
            else:
                tail = " ".join((stderr or "").strip().splitlines()[-3:])[:300]
                detail = (f"{engine} exited {rc} but produced no "
                          f"artifacts{oom_note}; rules are "
                          "NOT_EVALUATED."
                          + (f" Engine said: {tail}" if tail else ""))
                if detail_extra:
                    detail = f"{detail_extra} {detail}"
        elif timed_out:
            status = "timeout_partial"
            detail = detail_extra or (
                f"Timed out after {timeout:g}s; partial artifacts "
                "were scanned.")
            if oom and "OutOfMemoryError" not in detail:
                detail += oom_note
        elif failed_dex or skipped_dex:
            status = "completed_partial"
            detail = detail_extra
            if oom and "OutOfMemoryError" not in detail:
                detail += oom_note
        elif rc == 0:
            status, detail = "completed", detail_extra
        else:
            status = "completed_partial"
            detail = detail_extra or (
                f"{engine} exited {rc}"
                + (" (Java OutOfMemoryError: heap too small for this "
                   "APK; partial artifacts scanned)" if oom else
                   "; partial artifacts scanned"))
            if detail_extra and oom \
                    and "OutOfMemoryError" not in detail:
                detail += oom_note
        return {"engine": engine, "binary": binary, "status": status,
                "detail": detail, "returncode": rc,
                "failed_dex": failed_dex, "skipped_dex": skipped_dex,
                "dex_decompiled": dex_done, "dex_total": dex_total,
                "duration_seconds": round(time.monotonic() - started, 3),
                "stdout_tail": stdout[-2000:],
                "stderr_tail": stderr[-2000:],
                "artifact_dir": str(out_dir)}
    except Exception as exc:  # spawn failure etc: honest engine_error
        return {"engine": engine, "status": "engine_error",
                "detail": f"{type(exc).__name__}: {exc}",
                "duration_seconds": round(time.monotonic() - started, 3)}
