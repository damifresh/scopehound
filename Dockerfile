# SCOPEHOUND — single multi-stage build.
#
# This root Dockerfile is the canonical build. Render's Docker runtime
# auto-detects a Dockerfile at the repo root, and a plain `docker build .`
# works from anywhere. It is byte-for-byte the same build as
# deploy/Dockerfile.render (kept there too for the docker-compose / README
# path). Do not edit both — edit this one and mirror if needed.

# --------------------------------------------------------------------------
# Stage 1: build the two Go binaries from the module in ./scopehound.
# --------------------------------------------------------------------------
FROM golang:1.24-bookworm AS gobuild
WORKDIR /module
COPY scopehound/go.mod ./
RUN go mod download 2>/dev/null || true
# COPY scopehound/ ./ places the module root (go.mod, cmd/, agents/, ...) at
# /module itself, so build targets are ./cmd/... (not ./scopehound/cmd/...).
COPY scopehound/ ./
RUN CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o /out/scanner ./cmd/scanner \
 && CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o /out/dashboard ./cmd/dashboard \
 && install -m 0755 /out/scanner /usr/local/bin/scanner \
 && install -m 0755 /out/dashboard /usr/local/bin/dashboard \
 && rm -rf /module /out

# --------------------------------------------------------------------------
# Stage 2: stage the Python fixtures (vulnerable + patched sibling).
# --------------------------------------------------------------------------
FROM python:3.12-slim AS pybuild
RUN mkdir -p /opt/scopehound/fixture
COPY fixtures/__init__.py /opt/scopehound/fixture/__init__.py
COPY fixtures/app.py /opt/scopehound/fixture/app.py
COPY fixtures/app_patched.py /opt/scopehound/fixture/app_patched.py

# --------------------------------------------------------------------------
# Stage 3: final runtime. One container, four processes.
# --------------------------------------------------------------------------
FROM python:3.12-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends curl \
 && rm -rf /var/lib/apt/lists/*
RUN pip install --no-cache-dir fastapi uvicorn
COPY --from=gobuild /usr/local/bin/scanner /usr/local/bin/scanner
COPY --from=gobuild /usr/local/bin/dashboard /usr/local/bin/dashboard
COPY --from=pybuild /opt/scopehound /opt/scopehound
COPY deploy/supervise.sh /usr/local/bin/supervise.sh
RUN chmod +x /usr/local/bin/supervise.sh

# Pin PORT=8080 (Render injects its own; the dashboard must stay on 8080).
ENV FIXTURE_BASE=http://127.0.0.1:8081 \
    PATCHED_BASE=http://127.0.0.1:8083 \
    DATA_DIR=/tmp/scopehound-render \
    PORT=8080 \
    PYTHONUNBUFFERED=1
VOLUME ["/tmp/scopehound-render"]
EXPOSE 8080
HEALTHCHECK --interval=15s --timeout=5s --start-period=25s --retries=3 \
  CMD curl -fsS http://127.0.0.1:8080/healthz || exit 1
ENTRYPOINT ["/usr/local/bin/supervise.sh"]