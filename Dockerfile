FROM rust:1-bookworm AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src src
COPY static static
RUN cargo build --release --locked

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates && rm -rf /var/lib/apt/lists/* \
    && useradd -m app && mkdir /data && chown app /data
COPY --from=build /src/target/release/helfreview /usr/local/bin/helfreview
ENV DB_PATH=/data/helfreview.db
USER app
VOLUME /data
EXPOSE 8000
CMD ["helfreview", "serve", "--listen", "0.0.0.0:8000"]
