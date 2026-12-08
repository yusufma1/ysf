# Build a small, self-contained relay image.
FROM rust:1-slim AS build
RUN apt-get update \
    && apt-get install -y --no-install-recommends build-essential \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY Cargo.toml Cargo.lock rustfmt.toml ./
COPY src ./src
RUN cargo build --release --locked

FROM debian:stable-slim
RUN useradd --system --uid 10001 --no-create-home ysf
COPY --from=build /src/target/release/ysf /usr/local/bin/ysf
USER ysf
EXPOSE 9000
# The relay is a pure forwarder: mount nothing, grant nothing.
ENTRYPOINT ["/usr/local/bin/ysf", "relay", "--listen", "0.0.0.0:9000"]
