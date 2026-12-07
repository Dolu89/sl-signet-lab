# syntax=docker/dockerfile:1
# sl-server, sl-observer and sl-miner-sim from mutatrum/stratum-local,
# pinned to the v0.2.0 release (spec v0.2.0, not wire-compatible with v0.1.0).
FROM ubuntu:24.04 AS build

ARG SL_REPO=https://github.com/mutatrum/stratum-local.git
ARG SL_COMMIT=8883a42e71b04f579371c1cdaa388491cbe2cf28

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
       build-essential cmake pkg-config capnproto libcapnp-dev git ca-certificates \
    && rm -rf /var/lib/apt/lists/*

RUN git clone "${SL_REPO}" /src \
    && git -C /src checkout --detach "${SL_COMMIT}"

RUN cmake -S /src -B /build -DCMAKE_BUILD_TYPE=Release \
    && cmake --build /build -j"$(nproc)" --target sl-server sl-observer sl-miner-sim

FROM ubuntu:24.04

RUN apt-get update \
    && apt-get install -y --no-install-recommends libcapnp-1.0.1 \
    && rm -rf /var/lib/apt/lists/* \
    && (userdel -r ubuntu 2>/dev/null || true) \
    && useradd --uid 1000 --system --shell /usr/sbin/nologin stratum \
    && mkdir -p /ipc && chown stratum /ipc

COPY --from=build /build/sl-server /build/sl-observer /build/sl-miner-sim /usr/local/bin/

USER stratum
EXPOSE 3332 8080
ENTRYPOINT ["sl-server"]
