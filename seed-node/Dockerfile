FROM rust:1.84-slim AS builder
WORKDIR /app
COPY Cargo.toml ./
RUN mkdir src && echo "fn main() {}" > src/main.rs && cargo build --release && rm -rf src
COPY src ./src
RUN touch src/main.rs && cargo build --release

FROM gcr.io/distroless/cc-debian12:nonroot
ENV LISTEN_ADDR=0.0.0.0:8787
USER 65532:65532
COPY --from=builder /app/target/release/tweeter-seed-node /usr/local/bin/tweeter-seed-node
EXPOSE 8787
ENTRYPOINT ["/usr/local/bin/tweeter-seed-node"]
