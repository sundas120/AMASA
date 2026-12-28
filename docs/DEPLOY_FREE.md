# AMASA ko free online live karna

Google Drive server nahi chala sakta (sirf file storage hai). Flask tool
ko free live karne ke options, December 2026 ki checked maloomat ke
mutabiq:

## Correction: Hugging Face Docker Space ab free nahi hai
Hugging Face ki official docs ke mutabiq Static Spaces free hain, lekin
Gradio/Docker Spaces (jo compute par chalte hain) banane ke liye paid
plan chahiye — personal account ke liye PRO ($9/month). Is liye AMASA
ka Docker Space free account par nahi banega.

## 1. Render.com — asal free option (recommended pehle try karo)
1. Project GitHub par push karo (private repo bhi chalega)
2. render.com par account banao -> New -> Blueprint -> repo select karo
   (`render.yaml` pehle se hai, Docker runtime use hoga, is liye
   JADX + Apktool image mein shamil hain)
3. URL milega: `https://amasa.onrender.com` jaisa

Limits sach ke saath:
- Free instance sirf **512 MB RAM / 0.1 CPU** hai. Dashboard aur chhoti
  APK theek chalegi; bari APK par JADX slow ho sakta hai ya memory
  khatam ho sakti hai. Dockerfile mein JVM heap 256 MB par cap kar di
  hai taake free instance par fit ho.
- 15 minute idle ke baad service so jati hai; pehli request par
  ~1 minute lag sakta hai.
- Disk ephemeral hai: restart/redeploy par purane scans ur jate hain,
  demo job wapas aa jata hai.

## 2. PythonAnywhere — free, lekin sirf built-in engine
Flask chal jata hai magar JADX/Apktool install nahi ho sakte, is liye
wo do engines NOT_EVALUATED rahenge (jhooti "clean" report nahi
banegi). Sirf demo/dashboard dikhane ke liye theek hai.

## 3. Google Cloud Run / Oracle Cloud Always Free — card chahiye
Dono par Docker/VM ke saath teeno engines araam se chalte hain aur
resources Render Free se kahin zyada hain, lekin account ke liye
billing card lazmi hai (free tier ke andar charge nahi hota).

## Security note
Public live karne se pehle `AMASA_API_TOKEN` environment variable set
karna behtar hai, warna koi bhi APK upload kar sakta hai. Token set ho
to upload/report download ke liye `X-AMASA-Token` header chahiye hota
hai (browser form ke liye token wala setup alag se karna hoga, is liye
demo/viva ke liye bina token ke bhi chal sakta hai — bas link sirf
apne logon ko do).


## Railway persistence (issue 12) + token (issues 2/3/13)

Live AMASA runs on Railway with `AMASA_DATA_DIR=/tmp/amasa-jobs`, which
is ephemeral: every redeploy wipes previous scans. Code is already
ready for a persistent disk; attaching one is a Railway account action:

1. Railway project -> service `web` -> **Volumes** -> Add Volume.
2. Mount path: `/data`
3. Service variables: set `AMASA_DATA_DIR=/data/amasa-jobs`
4. Redeploy. Scans then survive redeploys.

Note: Railway Volumes may require a paid plan after the trial; no card
was added by the assistant. Until a volume is attached, a disappearing
scan after redeploy is expected behaviour, not a scan failure.

Token: set `AMASA_API_TOKEN` in service variables to gate history, the
jobs API, writes and report downloads (`X-AMASA-Token` header, or
`?token=` for the browser history page). Job import/demo POST routes
are disabled (403) unless a token is configured. Browser APK upload
has no token field, so enabling a token makes upload API-only.
