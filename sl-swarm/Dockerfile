# syntax=docker/dockerfile:1
# Build context: repository root (needs libslclient/ and sl-swarm/).
FROM ubuntu:24.04 AS build

RUN apt-get update \
    && apt-get install -y --no-install-recommends g++ cmake make libssl-dev \
    && rm -rf /var/lib/apt/lists/*

COPY libslclient /src/libslclient
COPY sl-swarm /src/sl-swarm

# Build, then run the library tests (spec test vectors) as part of the build.
RUN cmake -S /src/sl-swarm -B /build -DCMAKE_BUILD_TYPE=Release \
    && cmake --build /build -j"$(nproc)" \
    && /build/test_slc

FROM ubuntu:24.04
RUN apt-get update \
    && apt-get install -y --no-install-recommends libssl3t64 ca-certificates \
    && rm -rf /var/lib/apt/lists/*
COPY --from=build /build/sl-swarm /usr/local/bin/sl-swarm
USER ubuntu
ENTRYPOINT ["sl-swarm"]
CMD ["--help"]
