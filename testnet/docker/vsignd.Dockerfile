# vsignd, built from this repository (context: the repository root).
FROM rust:1-alpine AS build
RUN apk add --no-cache musl-dev
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src src
COPY tests tests
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    cargo build --release --locked --features openbao,softsign \
 && install -m 755 target/release/vsignd /vsignd

FROM alpine:3.22
RUN adduser -D -u 10002 vsign
COPY --from=build /vsignd /usr/local/bin/vsignd
USER vsign
ENTRYPOINT ["vsignd"]
