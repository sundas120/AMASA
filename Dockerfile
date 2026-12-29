# AMASA live deployment image (Hugging Face Spaces / Render Docker /
# Google Cloud Run / Fly.io). Includes JADX + Apktool so all three
# engines run on real APKs, not just the built-in DEX analysis.
FROM python:3.12-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
        default-jre-headless apktool curl unzip \
    && curl -fsSL -o /tmp/jadx.zip \
        https://github.com/skylot/jadx/releases/download/v1.5.1/jadx-1.5.1.zip \
    && unzip -q /tmp/jadx.zip -d /opt/jadx \
    && ln -s /opt/jadx/bin/jadx /usr/local/bin/jadx \
    && rm /tmp/jadx.zip \
    && rm -rf /var/lib/apt/lists/* \
    && command -v jadx && command -v apktool && command -v java

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
# Binary files (100 synthetic APKs, sample PDFs, demo_job.json) travelled
# as a base64 archive because the upload channel is text-only; unpack
# FIRST, then copy the repo over it so newer repo files always win.
COPY amasa-project.tar.gz.b64.part* ./
RUN if ls amasa-project.tar.gz.b64.part* >/dev/null 2>&1; then cat amasa-project.tar.gz.b64.part* | base64 -d | tar -xzf -; fi
COPY . .

# JADX OOM-killed a real 7 MB APK at -Xmx256m on Railway (2026-12-24
# AndroGoat scan: died at 47%). 1 GB heap + limited JADX threads fits
# Railway trial RAM; smaller hosts can override JAVA_TOOL_OPTIONS.
# Issue 12: /tmp is ephemeral (redeploy wipes scans). On Railway attach
# a Volume mounted at /data and set AMASA_DATA_DIR=/data/amasa-jobs in
# service variables; code already honours AMASA_DATA_DIR.
ENV HOST=0.0.0.0 PORT=7860 AMASA_DATA_DIR=/tmp/amasa-jobs \
    JAVA_TOOL_OPTIONS="-Xmx384m" AMASA_EXTRACTION=sequential
EXPOSE 7860
CMD ["sh", "-c", "gunicorn --bind 0.0.0.0:${PORT:-7860} --workers 1 --threads 4 --timeout 600 app:app"]
