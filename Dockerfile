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
COPY vendor/sqlx-core-0.8.6/ vendor/sqlx-core-0.8.6/
COPY vendor/sqlx-postgres-0.8.6/ vendor/sqlx-postgres-0.8.6/
RUN cargo build --release --locked

FROM debian:12.14-slim
WORKDIR /app
COPY --from=rust /build/target/release/signstead /usr/local/bin/signstead
COPY --from=ui /build/dist /app/ui
COPY --from=rust /build/vendor/sqlx-core-0.8.6/LICENSE-APACHE /build/vendor/sqlx-core-0.8.6/LICENSE-MIT /usr/share/licenses/signstead/sqlx-core/
COPY --from=rust /build/vendor/sqlx-postgres-0.8.6/LICENSE-APACHE /build/vendor/sqlx-postgres-0.8.6/LICENSE-MIT /usr/share/licenses/signstead/sqlx-postgres/
ENV SIGNSTEAD_UI_DIR=/app/ui
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/signstead"]
CMD ["serve"]
