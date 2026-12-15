FROM rust:1.84-slim AS builder
WORKDIR /app
COPY Cargo.toml ./
RUN mkdir src && echo "fn main() {}" > src/main.rs && cargo build --release && rm -rf src
COPY src ./src
RUN touch src/main.rs && cargo build --release && mkdir -p -m 0700 /out-data

FROM gcr.io/distroless/cc-debian12:nonroot
ENV LISTEN_ADDR=0.0.0.0:8787
ENV SEED_KEY_FILE=/data/seed-node.key
ENV SEED_DB_FILE=/data/seed-node.db
USER 65532:65532
WORKDIR /data
COPY --from=builder --chown=65532:65532 /out-data /data
COPY --from=builder /app/target/release/tweeter-seed-node /usr/local/bin/tweeter-seed-node
EXPOSE 8787
ENTRYPOINT ["/usr/local/bin/tweeter-seed-node"]
