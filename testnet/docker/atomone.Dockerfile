# atomoned from its GitHub release, checked against the release's SHA256SUMS.
FROM debian:bookworm-slim
ARG VERSION=v4.1.0
ARG TARGETARCH=amd64
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl jq \
 && rm -rf /var/lib/apt/lists/*
RUN set -eu; base="https://github.com/atomone-hub/atomone/releases/download/${VERSION}"; \
    bin="atomoned-${VERSION}-linux-${TARGETARCH}"; \
    curl -fsSLo "/tmp/${bin}" "${base}/${bin}"; \
    curl -fsSLo /tmp/SHA256SUMS "${base}/SHA256SUMS-${VERSION}.txt"; \
    (cd /tmp && grep " ${bin}\$" SHA256SUMS | sha256sum -c -); \
    install -m 755 "/tmp/${bin}" /usr/local/bin/atomoned; rm -f /tmp/*; \
    useradd -m -u 10001 atomone
USER atomone
ENTRYPOINT ["atomoned"]
