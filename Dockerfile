# syntax=docker/dockerfile:1.7
# CloudPilot Multi-Stage Multi-Arch Production Dockerfile
# Pinned toolchains: Node 24.23.0, pnpm 10.28.1, Rust 1.100.1, Alpine 3.21 (with postgresql17-client)
# Supports QEMU-free --platform=$BUILDPLATFORM cross-compilation for linux/amd64 and linux/arm64.

# -----------------------------------------------------------------------------
# Stage 1: Frontend build (Vue 3 + TypeScript + Vite)
# -----------------------------------------------------------------------------
FROM --platform=$BUILDPLATFORM node:24.23.0-alpine@sha256:c20202e30389495313c0525dea9595a486ff2b09dda6bdf40bf95706e2498a54 AS web-builder

WORKDIR /src/web
RUN npm install -g pnpm@10.28.1

COPY web/package.json web/pnpm-lock.yaml ./
RUN pnpm install --frozen-lockfile

COPY design/http/openapi.yaml /src/design/http/openapi.yaml
COPY web/ ./
RUN pnpm build

# -----------------------------------------------------------------------------
# Stage 2: Cross-compile helper (tonistiigi/xx)
# -----------------------------------------------------------------------------
FROM --platform=$BUILDPLATFORM tonistiigi/xx:1.6.1@sha256:923441d7c25f1e2eb5789f82d987693c47b8ed987c4ab3b075d6ed2b5d6779a3 AS xx

# -----------------------------------------------------------------------------
# Stage 3: Rust native binary build (--platform=$BUILDPLATFORM cross-compile)
# -----------------------------------------------------------------------------
FROM --platform=$BUILDPLATFORM rust:1.100.1-alpine3.21@sha256:ee8a7478373f5dd94e46fdea48778a0f01714a98c87103fe3906613aa39eca35 AS rust-builder

ARG TARGETPLATFORM
ARG BUILDPLATFORM

COPY --from=xx / /

RUN apk add --no-cache \
    clang \
    cmake \
    lld \
    make \
    perl \
    pkgconfig

RUN xx-apk add --no-cache \
    musl-dev \
    gcc

WORKDIR /src

# Pre-install target stdlib for cross-compilation (linux/amd64, linux/arm64)
RUN case "$TARGETPLATFORM" in \
        linux/amd64) rustup target add x86_64-unknown-linux-musl ;; \
        linux/arm64) rustup target add aarch64-unknown-linux-musl ;; \
        *) echo "Unsupported TARGETPLATFORM: $TARGETPLATFORM" >&2; exit 1 ;; \
    esac

# Copy workspace manifests first for dependency caching
COPY Cargo.toml Cargo.lock rust-toolchain.toml ./
COPY crates/cloudpilot/Cargo.toml crates/cloudpilot/Cargo.toml
COPY crates/cp-core/Cargo.toml crates/cp-core/Cargo.toml
COPY crates/cp-db/Cargo.toml crates/cp-db/Cargo.toml
COPY crates/cp-providers/Cargo.toml crates/cp-providers/Cargo.toml
COPY crates/cp-domain/Cargo.toml crates/cp-domain/Cargo.toml
COPY crates/cp-jobs/Cargo.toml crates/cp-jobs/Cargo.toml
COPY crates/cp-http/Cargo.toml crates/cp-http/Cargo.toml
COPY tests/Cargo.toml tests/Cargo.toml
COPY tests/sim/Cargo.toml tests/sim/Cargo.toml
COPY acceptance/runner/Cargo.toml acceptance/runner/Cargo.toml
COPY bench/Cargo.toml bench/Cargo.toml

# Copy workspace sources, migrations, and built web assets
COPY crates/ crates/
COPY migrations/ migrations/
COPY design/aws/iam_policies/ design/aws/iam_policies/
COPY tests/sim/ tests/sim/
COPY acceptance/runner/ acceptance/runner/
COPY bench/ bench/
COPY tests/src/ tests/src/
COPY --from=web-builder /src/web/dist web/dist

# Build locked release binary for target architecture
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/usr/local/cargo/git \
    xx-cargo build --locked --release --bin cloudpilot \
    && mkdir -p /out \
    && cp "target/$(xx-cargo --print-target-triple)/release/cloudpilot" /out/cloudpilot \
    && xx-verify /out/cloudpilot

# -----------------------------------------------------------------------------
# Stage 4: Target-arch Alpine base & QEMU-free rootfs assembly
# -----------------------------------------------------------------------------
FROM alpine:3.21@sha256:bc21487101ae47172509130ee1092cc273a831968d64b617776d1f69c81e42ab AS runtime-base

FROM --platform=$BUILDPLATFORM alpine:3.21@sha256:bc21487101ae47172509130ee1092cc273a831968d64b617776d1f69c81e42ab AS runtime-prep

ARG TARGETARCH

COPY --from=runtime-base / /rootfs

RUN case "$TARGETARCH" in \
        amd64) APK_ARCH=x86_64 ;; \
        arm64) APK_ARCH=aarch64 ;; \
        *) echo "Unsupported TARGETARCH: $TARGETARCH" >&2; exit 1 ;; \
    esac \
    && apk --root /rootfs \
        --keys-dir /rootfs/etc/apk/keys \
        --repositories-file /rootfs/etc/apk/repositories \
        --arch "$APK_ARCH" \
        --no-scripts \
        add --no-cache \
        ca-certificates \
        ca-certificates-bundle \
        curl \
        postgresql17-client \
        tzdata \
    && ln -snf postgresql17 /rootfs/usr/libexec/postgresql \
    && for bin in /rootfs/usr/libexec/postgresql17/*; do \
        base=$(basename "$bin"); \
        [ "$base" = "PG_VERSION" ] && continue; \
        ln -snf "/usr/libexec/postgresql/$base" "/rootfs/usr/bin/$base"; \
    done \
    && printf "cloudpilot:x:10001:10001:CloudPilot:/app:/sbin/nologin\n" >> /rootfs/etc/passwd \
    && printf "cloudpilot:x:10001:\n" >> /rootfs/etc/group \
    && printf "cloudpilot:!::0:::::\n" >> /rootfs/etc/shadow \
    && mkdir -p /rootfs/app/web/dist /rootfs/app/migrations /rootfs/var/lib/cloudpilot/data /rootfs/var/lib/cloudpilot/backups /rootfs/run/secrets /rootfs/usr/share/licenses/cloudpilot \
    && chown -R 10001:10001 /rootfs/app /rootfs/var/lib/cloudpilot \
    && chmod 1777 /rootfs/var/lib/cloudpilot /rootfs/var/lib/cloudpilot/data /rootfs/var/lib/cloudpilot/backups

# -----------------------------------------------------------------------------
# Stage 5: Minimal non-root runtime image (Alpine 3.21 + postgresql17-client)
# -----------------------------------------------------------------------------
FROM alpine:3.21@sha256:bc21487101ae47172509130ee1092cc273a831968d64b617776d1f69c81e42ab AS runtime

COPY --from=runtime-prep /rootfs /

WORKDIR /app

COPY --from=rust-builder /out/cloudpilot /usr/local/bin/cloudpilot
COPY --from=web-builder --chown=10001:10001 /src/web/dist /app/web/dist
COPY --chown=10001:10001 migrations/ /app/migrations/
COPY LICENSE NOTICE THIRD_PARTY_LICENSES /app/
COPY LICENSE NOTICE THIRD_PARTY_LICENSES /usr/share/licenses/cloudpilot/
COPY --chmod=0444 LICENSE /LICENSE
COPY --chmod=0444 NOTICE /NOTICE
COPY --chmod=0444 docs/upstream/cloudfuse_MIT_LICENSE.txt /licenses/cloudfuse_MIT_LICENSE.txt
COPY --chmod=0444 THIRD_PARTY_LICENSES /licenses/THIRD_PARTY_LICENSES.txt

ENV CP_LISTEN_ADDR=0.0.0.0:8080 \
    CP_STATIC_DIR=/app/web/dist \
    CP_MIGRATIONS_DIR=/app/migrations \
    CP_DATA_DIR=/var/lib/cloudpilot/data \
    CP_BACKUP_DIR=/var/lib/cloudpilot/backups \
    CP_SECRETS_DIR=/run/secrets \
    TZ=UTC

EXPOSE 8080

USER 10001:10001

HEALTHCHECK --interval=15s --timeout=5s --start-period=20s --retries=3 \
    CMD curl -fsS http://127.0.0.1:8080/healthz || exit 1

CMD ["cloudpilot", "serve", "--listen", "0.0.0.0:8080"]
