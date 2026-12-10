# Build context is the repository root (see docker-compose.yml), so the
# agent binaries can be built here and served by the server.

# --- Agent binaries: static (musl) builds for x86_64 and aarch64 ------------
# zig (from PyPI) is the C cross-compiler for ring's bits of C, so one stage
# builds both CPU types without a separate toolchain per target.
FROM python:3.13-bookworm AS agent
ENV RUSTUP_HOME=/usr/local/rustup CARGO_HOME=/usr/local/cargo PATH=/usr/local/cargo/bin:$PATH
RUN pip install --no-cache-dir "ziglang==0.14.*" "cargo-zigbuild==0.24.*" \
 && curl --proto '=https' --tlsv1.2 -sSf https://static.rust-lang.org/rustup/dist/$(uname -m)-unknown-linux-gnu/rustup-init -o /tmp/rustup-init \
 && chmod +x /tmp/rustup-init && /tmp/rustup-init -y --profile minimal --no-modify-path && rm /tmp/rustup-init \
 && rustup target add x86_64-unknown-linux-musl aarch64-unknown-linux-musl
WORKDIR /src
COPY agent/Cargo.toml agent/Cargo.lock ./
# Fetch dependencies in their own layer so code changes rebuild quickly.
RUN mkdir src && echo 'fn main() {}' > src/main.rs && cargo fetch --locked && rm -rf src
COPY agent/ ./
RUN cargo zigbuild --locked --release --target x86_64-unknown-linux-musl --target aarch64-unknown-linux-musl \
 && mkdir /dist \
 && cp target/x86_64-unknown-linux-musl/release/vulnwarden-agent /dist/vulnwarden-agent-x86_64 \
 && cp target/aarch64-unknown-linux-musl/release/vulnwarden-agent /dist/vulnwarden-agent-aarch64

# --- Server -----------------------------------------------------------------
FROM python:3.13-slim

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1
WORKDIR /srv

COPY server/pyproject.toml ./
COPY server/app ./app
RUN pip install . && useradd --system --uid 10001 vulnwarden
COPY --from=agent /dist /srv/agent-dist

USER vulnwarden
EXPOSE 8080 8443
HEALTHCHECK --interval=30s --timeout=5s --retries=3 \
  CMD python -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8080/api/health').status==200 else 1)"
CMD ["python", "-m", "app.serve"]
