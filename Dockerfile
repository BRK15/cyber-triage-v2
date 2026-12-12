# Cyber Triage v2: one image serving the FastAPI API and the built React dashboard.

# ---- 1. build the dashboard ----
FROM node:22-slim AS web
WORKDIR /web
COPY web/package.json web/package-lock.json ./
RUN npm ci
COPY web/ ./
RUN npm run build

# ---- 2. python app ----
FROM python:3.12-slim
COPY --from=ghcr.io/astral-sh/uv:0.9 /uv /usr/local/bin/uv
ENV PYTHONUNBUFFERED=1 UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy UV_NO_SYNC=1 \
    DATA_DIR=/app/data PORT=8000
WORKDIR /app

# dependencies first (cached layer), then the project
COPY pyproject.toml uv.lock ./
RUN uv sync --locked --no-dev --no-install-project
COPY src ./src
RUN uv sync --locked --no-dev
COPY scripts ./scripts
COPY playbooks ./playbooks
COPY eval ./eval
COPY demo ./demo
COPY --from=web /web/dist ./web/dist

# BAKE_DATA=1 (default, used by Hugging Face) downloads Sigma rules + builds the ATT&CK index at build time,
# because free Spaces have no persistent disk. docker compose sets 0 and mounts ./data instead.
ARG BAKE_DATA=1
RUN if [ "$BAKE_DATA" = "1" ]; then uv run triage setup; fi
# Hugging Face runs containers as uid 1000
RUN chown -R 1000:1000 /app

EXPOSE 8000
CMD ["sh", "-c", "uv run triage setup && exec uv run uvicorn triage.api.main:app --host 0.0.0.0 --port ${PORT}"]
