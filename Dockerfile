FROM oven/bun:1.4.3 AS ui
WORKDIR /build
COPY frontend/package.json frontend/bun.lock ./
RUN bun install --frozen-lockfile
COPY frontend/ ./
RUN bun run build

FROM rust:1.96.0-bookworm AS rust
WORKDIR /build
COPY Cargo.toml Cargo.lock ./
COPY migrations/ migrations/
COPY src/ src/
RUN cargo build --release --locked

FROM debian:12.14-slim
WORKDIR /app
COPY --from=rust /build/target/release/signstead /usr/local/bin/signstead
COPY --from=ui /build/dist /app/ui
ENV SIGNSTEAD_UI_DIR=/app/ui
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/signstead"]
CMD ["serve"]
