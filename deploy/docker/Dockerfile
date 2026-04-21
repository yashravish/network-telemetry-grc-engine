# ---- stage 1: build -----------------------------------------------------------
# Chosen: debian:bookworm-slim for a glibc toolchain that matches most corporate
# Linux hosts; Alpine/musl is tempting for size but we rely on libpcap which
# compiles cleanly and predictably against glibc. A distroless runtime would be
# even smaller but lacks a shell for operator debugging.
FROM debian:bookworm-slim AS build

ARG DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
        build-essential cmake git ca-certificates \
        libpcap-dev \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /src
COPY CMakeLists.txt /src/
COPY include /src/include
COPY src /src/src
COPY tests /src/tests
COPY configs /src/configs

RUN cmake -S /src -B /src/build -DCMAKE_BUILD_TYPE=Release -DNTG_BUILD_TESTS=OFF \
    && cmake --build /src/build --parallel "$(nproc)" --target ntg_engine \
    && strip /src/build/ntg_engine

# ---- stage 2: runtime ---------------------------------------------------------
FROM debian:bookworm-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
        libpcap0.8 ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --system --gid 1001 ntg \
    && useradd  --system --uid 1001 --gid ntg --home /var/lib/ntg --shell /usr/sbin/nologin ntg

COPY --from=build /src/build/ntg_engine /usr/local/bin/ntg_engine
COPY configs /etc/ntg/configs

RUN mkdir -p /var/lib/ntg/out && chown -R ntg:ntg /var/lib/ntg

USER ntg
WORKDIR /var/lib/ntg

# NOTE: packet capture requires CAP_NET_RAW / CAP_NET_ADMIN at runtime. The
# container starts as a non-root user; operators must grant these caps (e.g.
# --cap-add=NET_RAW --cap-add=NET_ADMIN or in Kubernetes via securityContext)
# or run with hostNetwork to see traffic. Without them, live capture fails
# fast with a clear libpcap error - see docs/deployment.md for details.

EXPOSE 9090
ENTRYPOINT ["/usr/local/bin/ntg_engine"]
CMD ["/etc/ntg/configs/engine.json"]
