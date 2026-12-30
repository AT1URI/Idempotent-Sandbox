FROM rust:1-bookworm AS builder

WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src ./src
RUN cargo build --release --locked --bin idempotent-sandbox \
    && strip target/release/idempotent-sandbox

FROM gcr.io/distroless/cc-debian13:nonroot

COPY --from=builder /src/target/release/idempotent-sandbox /usr/local/bin/idempotent-sandbox

USER 65532:65532

ENV PORT=8080 \
    JOURNAL_DIR=/var/lib/idempotent-sandbox/journals \
    RUST_LOG=info

EXPOSE 8080

ENTRYPOINT ["/usr/local/bin/idempotent-sandbox"]
