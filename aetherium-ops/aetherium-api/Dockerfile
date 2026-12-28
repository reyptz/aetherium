# syntax=docker/dockerfile:1

FROM rust:1.100-bookworm AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src ./src
COPY crates ./crates
# Les caches accélèrent les reconstructions ; les binaires en sont extraits.
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    cargo build --release --locked -p aetherium-api -p socle \
    && install -D -t /out target/release/aetherium-api target/release/socle

FROM debian:bookworm-slim
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl tini docker.io \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --uid 10001 --home-dir /app --create-home aetherium
COPY --from=build /out/aetherium-api /usr/local/bin/aetherium-api
COPY --from=build /out/socle /usr/local/bin/socle
USER 10001:10001
WORKDIR /app
ENV AETHERIUM_BIND=0.0.0.0:8080 \
    AETHERIUM_SOCLE_REPO_ROOT=/repo
EXPOSE 8080 9464
ENTRYPOINT ["/usr/bin/tini", "--", "/usr/local/bin/aetherium-api"]
