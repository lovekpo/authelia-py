# syntax=docker/dockerfile:1

# --- builder: install deps + project into /app/.venv via uv ---
# Same base image as the runtime: the venv links to this exact interpreter, so the
# two stages must never drift apart (a 3.14 venv cannot run on a 3.15 runtime).
FROM python:3.15-slim-bookworm AS builder
COPY --from=ghcr.io/astral-sh/uv:0.14.0 /uv /uvx /bin/

ENV UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    UV_PYTHON_DOWNLOADS=never

WORKDIR /app

# Dependencies first (cached unless the lockfile changes).
COPY pyproject.toml uv.lock README.md ./
RUN --mount=type=cache,target=/root/.cache/uv \
    uv sync --frozen --no-install-project --no-dev --extra memory

COPY app ./app
COPY alembic.ini ./
COPY migrations ./migrations
RUN --mount=type=cache,target=/root/.cache/uv \
    uv sync --frozen --no-dev --extra memory

# --- runtime: slim image with the venv + source, non-root ---
FROM python:3.15-slim-bookworm

WORKDIR /app

# curl backs the container health check without starting a Python interpreter.
RUN apt-get update \
 && apt-get install -y --no-install-recommends curl \
 && rm -rf /var/lib/apt/lists/*

RUN groupadd --system authelia \
 && useradd --system --gid authelia --create-home --home-dir /home/authelia authelia \
 && mkdir -p /config && chown authelia:authelia /config

COPY --from=builder --chown=authelia:authelia /app /app

ENV PATH="/app/.venv/bin:$PATH" \
    PYTHONUNBUFFERED=1 \
    HOME=/home/authelia \
    CONFIG_FILE=/config/configuration.yml \
    GUNICORN_WORKERS=2

USER authelia
EXPOSE 9091
VOLUME ["/config"]

HEALTHCHECK --interval=30s --timeout=3s --start-period=10s \
  CMD curl -fsS --max-time 3 http://127.0.0.1:9091/api/health || exit 1

# gunicorn manages uvicorn workers (bind/workers/worker class/logging in
# app/entrypoints/gunicorn_conf.py; GUNICORN_WORKERS sets the count). Sessions live in
# Redis, so workers are stateless (memory:// is refused in production).
CMD ["gunicorn", "-c", "python:app.entrypoints.gunicorn_conf", "app.main:app"]
