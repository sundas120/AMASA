# Cloud Scan — GitHub ki RAM, tumhara PC free

Bari APK local PC par RAM ki wajah se timeout ho jati hai? Cloud Scan
scan ko **GitHub Actions runner** par bhej deta hai: **4 processors,
16 GB RAM**, teenon engines (JADX + Apktool + Androguard) parallel.
Sirf RAM nahi, **saaray 4 processors bhi GitHub ke istemal hotay
hain**: JADX threads = `nproc` (4), Apktool jobs = 2 sath sath.
Tumharay PC ki RAM aur processors bilkul istemal nahi hotay.

## Kaise chalta hai

1. Dashboard mein **☁ Cloud Scan (GitHub RAM)** kholo.
2. APK ka **direct HTTPS link** do — masalan kisi GitHub Release asset
   ka link, ya koi bhi direct download link.
3. **GitHub par Scan Start Karo** dabao. Page status poll karta rahega
   (seconds ke sath).
4. Scan complete honay par result (job + 4 PDF reports) khud import
   hokar dashboard khul jayega.

Peeche `.github/workflows/cloud-scan.yml` chalta hai: Java + JADX
(official release) + Apktool install, APK download (200 MB cap),
`scripts/cloud_scan.py` se parallel scan, result artifact
`amasa-cloud-result` (1 din retention).

## Setup (aik dafa)

Dashboard ko workflow start karne ke liye GitHub token chahiye:

1. GitHub → Settings → Developer settings → **Fine-grained tokens**
2. Repository: `sundas120/AMASA`, permission **Actions: Read and write**
3. PowerShell mein token environment variable mein rakho, phir AMASA chalao:

```powershell
$env:AMASA_GITHUB_TOKEN = "github_pat_..."
python app.py
```

Token kabhi code, file ya chat mein mat likho — sirf environment
variable. Repo badalna ho to `AMASA_GITHUB_REPO=owner/repo` set karo.

## ⚠ Privacy warning

AMASA repo **public** hai. Cloud scan mein APK ka link aur run log
har kisi ko nazar aata hai. Sirf test / open-source / intentionally
vulnerable APK cloud par bhejo. Private ya kisi company ki APK
**local** scan karo.

## Manual tareeqa (dashboard ke baghair)

GitHub repo → Actions → **AMASA Cloud Scan** → Run workflow →
`apk_url` do. Complete honay par artifact `amasa-cloud-result`
download karo; us mein `job.json` + `reports/*.pdf` honge.
