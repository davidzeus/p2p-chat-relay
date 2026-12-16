# Stage 1: Builder
FROM rust:1.85-slim-bookworm AS builder

WORKDIR /app

# Cache de dependencias antes de copiar el código fuente
COPY Cargo.toml ./
RUN mkdir -p src && echo "fn main() {}" > src/main.rs
RUN cargo build --release && rm -rf src

# Compilación final con código real
COPY src ./src
RUN touch src/main.rs && cargo build --release && strip target/release/p2p-chat-relay

# Stage 2: Runtime mínimo sin privilegios
FROM debian:bookworm-slim

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --no-create-home --shell /usr/sbin/nologin appuser

COPY --from=builder /app/target/release/p2p-chat-relay /usr/local/bin/p2p-chat-relay

USER appuser

EXPOSE 8080

ENTRYPOINT ["/usr/local/bin/p2p-chat-relay"]
