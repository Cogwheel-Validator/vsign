# OpenBao with the vsign signer plugin built with cgo, so its pkcs11 key backend
# works, plus SoftHSM and OpenSC's pkcs11-tool for a software token. For tests:
# SoftHSM is not an HSM.
#
#   docker build -f docker/Dockerfile -t vsign-openbao-softhsm .
ARG OPENBAO_IMAGE=openbao/openbao:2.7.4

FROM golang:1.27-alpine AS build
RUN apk add --no-cache bash curl gcc linux-headers make musl-dev perl
WORKDIR /src
COPY scripts/openssl.sh scripts/
RUN scripts/openssl.sh
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ARG VERSION=v0.0.0-dev
RUN CGO_ENABLED=1 go build -trimpath -ldflags "-X main.version=${VERSION}" \
      -o /out/vsign-signer-openbao ./cmd/vsign-signer-openbao

FROM ${OPENBAO_IMAGE}
USER root
RUN apk add --no-cache softhsm opensc \
 && mkdir -p /vsign/plugins /vsign/tokens \
 && printf 'directories.tokendir = /vsign/tokens\nobjectstore.backend = file\nlog.level = ERROR\n' > /etc/softhsm2.conf \
 && chown -R openbao:openbao /vsign
COPY --from=build /out/vsign-signer-openbao /vsign/plugins/vsign-signer-openbao
ENV SOFTHSM2_CONF=/etc/softhsm2.conf
USER openbao
