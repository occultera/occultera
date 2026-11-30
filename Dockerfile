# SPDX-License-Identifier: AGPL-3.0-only
FROM python:3.15-slim

LABEL org.opencontainers.image.title="occultera" \
      org.opencontainers.image.description="Occultera — MCP server and AI alert triage for Wazuh" \
      org.opencontainers.image.licenses="AGPL-3.0-only" \
      org.opencontainers.image.source="https://github.com/occultera/occultera" \
      org.opencontainers.image.url="https://occultera.dev" \
      org.opencontainers.image.authors="Rüstem Duru <hello@occultera.dev>"

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1 \
    WDT_CONFIG=/app/config/environments.yaml \
    FORWARDED_ALLOW_IPS=127.0.0.1

WORKDIR /app
# requirements.lock: every package pinned with its hashes (tools/update-lock.sh regenerates it from requirements.txt)
COPY requirements.lock .
RUN pip install --require-hashes --no-deps -r requirements.lock && \
    useradd --system --uid 10001 --home /app occultera

COPY LICENSE NOTICE ./
COPY app ./app
COPY tools/mcp_bridge.py ./tools/
COPY config/demo.yaml config/environments.example.yaml ./config/
COPY config/context/demo.md config/context/demo5.md config/context/example.md ./config/context/
COPY config/seed/example.yaml config/seed/demo5.yaml ./config/seed/
# Audit trail (logs/audit.jsonl). Mount a volume here: the application keeps running when the path is not
# writable, but then nothing is audited.
RUN mkdir -p /app/logs && chown 10001:10001 /app/logs

USER 10001
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s --retries=3 \
  CMD python -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8080/healthz').status==200 else 1)"

# Behind a reverse proxy set FORWARDED_ALLOW_IPS to the proxy's address only ("*" allows X-Forwarded-For spoofing).
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8080", "--proxy-headers"]
