FROM rust:1.84-slim AS builder
WORKDIR /app
RUN apt-get update && apt-get install -y --no-install-recommends gcc libc6-dev && rm -rf /var/lib/apt/lists/*
COPY Cargo.toml Cargo.lock ./
RUN mkdir src && echo "fn main() {}" > src/main.rs && cargo build --release --locked && rm -rf src target/release/deps/zirp_seed_node*
COPY src ./src
RUN touch src/main.rs && cargo build --release --locked && mkdir -p -m 0700 /out-data

FROM gcr.io/distroless/cc-debian12:nonroot
ENV LISTEN_ADDR=0.0.0.0:8787
ENV SEED_KEY_FILE=/data/seed-node.key
ENV SEED_DB_FILE=/data/seed-node.db
USER 65532:65532
WORKDIR /data
COPY --from=builder --chown=65532:65532 /out-data /data
COPY --from=builder /app/target/release/zirp-seed-node /usr/local/bin/zirp-seed-node
EXPOSE 8787
ENTRYPOINT ["/usr/local/bin/zirp-seed-node"]
