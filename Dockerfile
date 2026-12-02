# syntax=docker/dockerfile:1

# ---------- Stage 1: build the React frontend ----------
FROM node:22-alpine AS frontend
WORKDIR /build
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY frontend/ ./
RUN npm run build

# ---------- Stage 2: Python runtime ----------
FROM python:3.12-slim AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    SECSCAN_DATABASE_URL=sqlite:////data/secscan.db \
    SECSCAN_FRONTEND_DIST=/app/frontend_dist \
    SEMGREP_SEND_METRICS=off \
    SEMGREP_ENABLE_VERSION_CHECK=0

# git is the only system dependency (shallow clones). Everything else is pip-installed.
RUN apt-get update \
    && apt-get install -y --no-install-recommends git ca-certificates \
    && rm -rf /var/lib/apt/lists/*

# Unprivileged user; /data holds the SQLite database (mount a volume here).
RUN useradd --create-home --uid 10001 --shell /usr/sbin/nologin secscan \
    && mkdir -p /data && chown secscan:secscan /data

WORKDIR /app
COPY requirements.txt ./
RUN pip install -r requirements.txt

COPY backend/app ./app
COPY --from=frontend /build/dist ./frontend_dist

USER secscan
VOLUME ["/data"]
EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
    CMD python -c "import urllib.request,sys; opener=urllib.request.build_opener(urllib.request.ProxyHandler({})); sys.exit(0 if opener.open('http://127.0.0.1:8000/api/health', timeout=4).status == 200 else 1)"

# Honour X-Forwarded-For only from addresses listed in FORWARDED_ALLOW_IPS (default: localhost).
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000", "--proxy-headers"]
