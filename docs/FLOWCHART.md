# AMASA — Working Flowchart

```mermaid
flowchart TD
    A["1. User uploads APK<br/>Dashboard upload button or scripts/scan_apk.py"] --> B["2. Validation + SHA-256<br/>AndroidManifest/classes.dex check, zip-slip & size guards"]
    B --> C["3. Three engines run independently"]
    C --> D["JADX<br/>DEX to Java decompile"]
    C --> E["Apktool<br/>Manifest + Smali + Resources"]
    C --> F["Androguard slot<br/>DEX/Manifest string analysis"]
    D --> G["4. Shared catalog: 110 rules<br/>94 presence + 16 absence detectors, CWE + MASVS"]
    E --> G
    F --> G
    G --> H["5. 110 rules x 3 engines = 330 results<br/>FOUND / NOT_FOUND / NOT_APPLICABLE /<br/>NOT_EVALUATED / ENGINE_ERROR / INCONCLUSIVE"]
    H --> I["6. Correlation<br/>AGREEMENT_3 / AGREEMENT_2 / SINGLE_ENGINE /<br/>NO_FINDING + Jaccard & Cohen's kappa"]
    I --> J["Dashboard<br/>health score, severity, findings"]
    I --> K["4 PDF reports<br/>JADX, Apktool, Androguard, Correlation"]
```

Notes:
- If JADX/Apktool is not installed, that engine reports NOT_EVALUATED —
  never a fake NOT_FOUND/"clean" result.
- Agreement between engines means multiple engines reported the same
  rule; it does not by itself prove a verified vulnerability.
- Findings are static-analysis indicators and need analyst verification.
