# Rule Quality Audit — 2026-12-27

User ki baat sahi thi: WhatsApp/Facebook par 34-34 "vulnerabilities"
show ho rahi theen. Ghoor se dekha to masla rules mein tha, apps mein nahi.

## Masla kya tha

1. **Mere-API-presence patterns** — `SharedPreferences`, `Base64`,
   `X509TrustManager`, `onReceivedSslError`, `DexClassLoader`,
   `Runtime.exec`, `ObjectInputStream`, `ZipInputStream`,
   `DocumentBuilderFactory` ka sirf naam milna hi finding ban jata tha.
   Ye sab normal Android hai; library code mein lazmi milta hai.
2. **Absence rules har app par** — root detection, password policy,
   FLAG_SECURE, certificate pinning jaisi missing-control findings
   flashlight app par bhi fire hoti theen.
3. **Library code app ka gunaah** — JADX tree mein androidx/okhttp/
   google library ka pattern app ki finding ban jata tha.
4. **Sab findings barabar** — useless pattern bhi Critical headline
   ban sakta tha.

## Fix

- 20 presence detectors tightened: sink + dangerous context lazmi
  (maslan empty `checkServerTrusted` hi finding hai, TrustManager
  implement karna nahi; `onReceivedSslError` mein `proceed()` lazmi,
  `cancel()` sahi behaviour hai; cleartext HTTP mein namespaces/
  placeholders/localhost excluded).
- Absence rules feature-gated: login nahi to password-policy finding
  nahi; sensitive data nahi to root-detection finding nahi.
  Feature na ho to status `NOT_APPLICABLE`, `FOUND` nahi.
- Library trees (androidx, com/google, kotlin, okhttp3, org/apache…)
  skipped, siwaye jab app khud usi package mein ho.
- Negative guards: XML parser + XXE hardening, CBC + HMAC,
  Realm + encryption key ek hi file mein hon to finding nahi.
- Har rule graded: **strong 55 / weak 41 / useless 14**
  (`detector_quality` catalog metadata mein). Confidence:
  strong 0.8, weak 0.5, useless 0.3. Adjusted risk mein quality
  weight: strong 1.0, weak 0.6, useless 0.25.

## Useless rules (informational only, kabhi headline nahi)

RESILIENCE-001/002/003/004/006/008 (root/debugger/emulator/obfuscation/
hooking/attestation absence — har app par fire), PLATFORM-012/013
(dangerous/excessive permissions — feature hai, flaw nahi),
PLATFORM-014 (tapjacking absence), PRIVACY-004 (SDK presence),
CODE-013 (printStackTrace), AUTH-012 (error message wording),
STORAGE-010 (temp file), NETWORK-013 (timeouts absence).

## Weak rules (41)

Real indicator lekin library/benign code se bhi match hota hai —
analyst verification lazmi, confidence 0.5. List catalog
`detector_quality == "weak"` se milti hai.

## Sach baat

Pattern finding ab bhi confirmed vulnerability nahi hai. Fix ka matlab
ye hai ke ab findings kam aur zyada meaningful hain; jo bachi hain un
par bhi analyst ko data-flow verify karna hoga. Ghera pairs par
discrimination ab bhi limited hai (string-slot engine source/sink
data-flow nahi karta) — numbers report mein diye gaye hain, chhupaye
nahi gaye.
