# syntax=docker/dockerfile:1
# Base image pinned to an exact patch tag (never `latest`/`3.12`), Debian bookworm.
FROM python:3.12.10-slim-bookworm AS base
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PYTHONPATH=/app
WORKDIR /app
# Dependency layer first so code edits do not re-download packages. Every package is pinned with ==.
COPY requirements.txt .
RUN pip install -r requirements.txt

# ---- test image: `make test` (adds pinned test deps + the tests) -------------------------------------------
FROM base AS test
COPY requirements-dev.txt .
RUN pip install -r requirements-dev.txt
COPY config ./config
COPY src ./src
COPY tests ./tests
COPY benchmarks ./benchmarks
COPY datasets ./datasets
COPY pytest.ini .
CMD ["python", "-m", "pytest", "-o", "addopts=", "-p", "no:cacheprovider", "-q"]

# ---- runtime image (the last stage is what a plain `docker build .` produces) ------------------------------
FROM base AS runtime
COPY config ./config
COPY src ./src
COPY datasets ./datasets
COPY benchmarks ./benchmarks
RUN useradd --create-home --uid 10001 app && mkdir -p /data && chown app /data
USER app
ENV VG_DB_PATH=/data/voiceguard.db VG_WORKERS=4
VOLUME /data
EXPOSE 8000
HEALTHCHECK --interval=15s --timeout=3s --start-period=30s \
  CMD python -c "import urllib.request as u; u.urlopen('http://127.0.0.1:8000/api/v1/health', timeout=2)" || exit 1
ENTRYPOINT ["python", "-m", "src.cli"]
# Default: run the simulated sample workflow, verify the invariants, print a summary, exit (non-zero on any violation).
CMD ["demo"]
