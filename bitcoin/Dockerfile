# syntax=docker/dockerfile:1
# Bitcoin Core with the multiprocess `bitcoin-node` binary (Mining IPC for sl-server).
FROM debian:bookworm-slim

ARG BITCOIN_VERSION=32.1
# From https://bitcoincore.org/bin/bitcoin-core-32.1/SHA256SUMS
ARG SHA256_AMD64=61545c17c3120fb7412f896d248b11993af04ec8817aad3649c55b2afb044963
ARG SHA256_ARM64=7ed37c7373eb6aa3e3f72842596a1afeba1b223717033cade9842b25773e1922
ARG TARGETARCH

RUN set -eux; \
    apt-get update; \
    apt-get install -y --no-install-recommends ca-certificates curl; \
    case "${TARGETARCH:-amd64}" in \
      amd64) triplet=x86_64-linux-gnu;  sum="${SHA256_AMD64}" ;; \
      arm64) triplet=aarch64-linux-gnu; sum="${SHA256_ARM64}" ;; \
      *) echo "unsupported architecture: ${TARGETARCH}" >&2; exit 1 ;; \
    esac; \
    curl -fsSL -o /tmp/bitcoin.tgz \
      "https://bitcoincore.org/bin/bitcoin-core-${BITCOIN_VERSION}/bitcoin-${BITCOIN_VERSION}-${triplet}.tar.gz"; \
    echo "${sum}  /tmp/bitcoin.tgz" | sha256sum -c -; \
    tar -xzf /tmp/bitcoin.tgz -C /tmp; \
    install -m 0755 "/tmp/bitcoin-${BITCOIN_VERSION}/libexec/bitcoin-node" /usr/local/bin/; \
    install -m 0755 "/tmp/bitcoin-${BITCOIN_VERSION}/bin/bitcoin-cli" /usr/local/bin/; \
    rm -rf /tmp/bitcoin*; \
    apt-get purge -y curl; apt-get autoremove -y; rm -rf /var/lib/apt/lists/*; \
    useradd --uid 1000 --create-home --home-dir /home/bitcoin bitcoin; \
    mkdir -p /data /ipc; chown bitcoin:bitcoin /data /ipc

COPY --chmod=0755 entrypoint.sh /usr/local/bin/entrypoint.sh

USER bitcoin
VOLUME ["/data", "/ipc"]
EXPOSE 38332
ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
