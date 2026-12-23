# gnoland (tm2, gno.land's Tendermint fork) and gnogenesis, built from a
# release tag. gnoland's [consensus.priv_validator.tmkms_listener] speaks the
# upstream Tendermint v0.34 privval protocol, Ed25519 keys only.
FROM golang:1.25-bookworm AS build
ARG GNO_VERSION=v1.8.1
RUN git clone --depth 1 --branch "${GNO_VERSION}" https://github.com/gnolang/gno /src
WORKDIR /src
RUN --mount=type=cache,target=/root/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    go build -trimpath -ldflags "-X github.com/gnolang/gno/tm2/pkg/version.Version=${GNO_VERSION}" \
      -o /out/gnoland ./gno.land/cmd/gnoland \
 && cd contribs/gnogenesis && go build -trimpath -o /out/gnogenesis .

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates \
 && rm -rf /var/lib/apt/lists/* && useradd -m -u 10004 gno
COPY --from=build /out/gnoland /out/gnogenesis /usr/local/bin/
# gnoland loads the Gno standard library from GNOROOT at run time
COPY --from=build /src/gnovm/stdlibs /gnoroot/gnovm/stdlibs
COPY --from=build /src/gnovm/tests/stdlibs /gnoroot/gnovm/tests/stdlibs
ENV GNOROOT=/gnoroot
USER gno
ENTRYPOINT ["gnoland"]
