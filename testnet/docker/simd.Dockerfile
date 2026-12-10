# simd, the Cosmos SDK's reference chain (simapp), built from a release tag.
# Cosmos SDK 0.55 runs CometBFT 0.40, which has ML-DSA-65 validator keys.
FROM golang:1.27-bookworm AS build
ARG SDK_VERSION=v0.55.2
RUN git clone --depth 1 --branch "${SDK_VERSION}" https://github.com/cosmos/cosmos-sdk /src
WORKDIR /src/simapp
RUN --mount=type=cache,target=/root/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    go build -trimpath -o /out/simd ./simd

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates \
 && rm -rf /var/lib/apt/lists/* && useradd -m -u 10003 simd
COPY --from=build /out/simd /usr/local/bin/simd
USER simd
ENTRYPOINT ["simd"]
