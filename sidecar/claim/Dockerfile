# Raccoon daily-claim sidecar image (linux/amd64, optional service next to the gateway).
# Build context is the repo root:
#   docker build -f sidecar/claim/Dockerfile -t raccoon2api-hub-claim .
FROM python:3.11-slim

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PLAYWRIGHT_BROWSERS_PATH=/ms-playwright \
    HOME=/home/claim \
    TMPDIR=/tmp/claim

RUN useradd --uid 10001 --create-home --shell /usr/sbin/nologin claim \
    && mkdir -p /app /data/raccoon /state /tmp/claim \
    && chown 10001:10001 /state /tmp/claim

WORKDIR /app
COPY sidecar/claim/requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r /app/requirements.txt \
    && playwright install --with-deps chromium \
    && rm -rf /var/lib/apt/lists/* \
    && chmod -R a+rX /ms-playwright

COPY sidecar/claim/claim_sidecar.py /app/claim_sidecar.py
COPY tools/claim_slider/raccoon_claim_slider.py /app/raccoon_claim_slider.py
RUN chmod -R a+rX /app

USER 10001:10001
EXPOSE 8793

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD python3 -c "import sys,urllib.request; \
sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8793/health', timeout=4).status == 200 else 1)"

ENTRYPOINT ["python3", "/app/claim_sidecar.py"]
