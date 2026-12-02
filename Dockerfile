FROM --platform=$BUILDPLATFORM oven/bun:1.4.3 AS ui
WORKDIR /build
COPY frontend/package.json frontend/bun.lock ./
RUN bun install --frozen-lockfile
COPY frontend/ ./
RUN bun run build

FROM --platform=$BUILDPLATFORM rust:1.96.0-bookworm AS rust
ARG BUILDARCH
ARG TARGETARCH
WORKDIR /build
COPY Cargo.toml Cargo.lock ./
COPY migrations/ migrations/
COPY src/ src/
COPY vendor/sqlx-core-0.8.6/ vendor/sqlx-core-0.8.6/
COPY vendor/sqlx-postgres-0.8.6/ vendor/sqlx-postgres-0.8.6/
RUN set -eu; \
    case "$TARGETARCH" in \
        amd64) target=x86_64-unknown-linux-gnu; cross=x86-64-linux-gnu; compiler=x86_64-linux-gnu-gcc ;; \
        arm64) target=aarch64-unknown-linux-gnu; cross=aarch64-linux-gnu; compiler=aarch64-linux-gnu-gcc ;; \
        *) echo "Unsupported target architecture: $TARGETARCH" >&2; exit 1 ;; \
    esac; \
    if [ "$BUILDARCH" != "$TARGETARCH" ]; then \
        apt-get update; \
        apt-get install -y --no-install-recommends "gcc-$cross" "libc6-dev-$TARGETARCH-cross"; \
        rm -rf /var/lib/apt/lists/*; \
        rustup target add "$target"; \
        case "$TARGETARCH" in \
            amd64) export CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER="$compiler" CC_x86_64_unknown_linux_gnu="$compiler" ;; \
            arm64) export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER="$compiler" CC_aarch64_unknown_linux_gnu="$compiler" ;; \
        esac; \
    fi; \
    cargo build --release --locked --target "$target"; \
    install -D "target/$target/release/signstead" /out/signstead

FROM debian:12.14-slim
WORKDIR /app
COPY --from=rust /out/signstead /usr/local/bin/signstead
COPY --from=ui /build/dist /app/ui
COPY LICENSE /usr/share/licenses/signstead/LICENSE
COPY --from=rust /build/vendor/sqlx-core-0.8.6/LICENSE-APACHE /build/vendor/sqlx-core-0.8.6/LICENSE-MIT /usr/share/licenses/signstead/sqlx-core/
COPY --from=rust /build/vendor/sqlx-postgres-0.8.6/LICENSE-APACHE /build/vendor/sqlx-postgres-0.8.6/LICENSE-MIT /usr/share/licenses/signstead/sqlx-postgres/
ENV SIGNSTEAD_UI_DIR=/app/ui
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/signstead"]
CMD ["serve"]
