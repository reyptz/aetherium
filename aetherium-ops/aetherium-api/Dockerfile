# syntax=docker/dockerfile:1

FROM rust:1.88-bookworm AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src ./src
COPY crates ./crates
RUN cargo build --release --locked -p aetherium-api -p socle

FROM debian:bookworm-slim
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl tini docker.io \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --uid 10001 --home-dir /app --create-home aetherium
COPY --from=build /src/target/release/aetherium-api /usr/local/bin/aetherium-api
COPY --from=build /src/target/release/socle /usr/local/bin/socle
RUN mkdir -p /data/socle /data/shinra/honeypots && chown -R aetherium:aetherium /data
USER 10001:10001
WORKDIR /app
ENV AETHERIUM_BIND=0.0.0.0:8080 \
    AETHERIUM_SOCLE_REPO_ROOT=/repo
EXPOSE 8080
ENTRYPOINT ["/usr/bin/tini", "--", "/usr/local/bin/aetherium-api"]
