# Multi-stage build for dpi-sentinel (non-root runtime)
FROM debian:bookworm-slim AS builder

ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    cmake \
    git \
    pkg-config \
    libpcap-dev \
    libssl-dev \
    ca-certificates \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /src
COPY CMakeLists.txt ./
COPY engine ./engine
COPY server ./server
COPY tests ./tests
COPY data ./data

RUN cmake -S . -B build -DCMAKE_BUILD_TYPE=Release -DDPI_BUILD_TESTS=OFF \
    && cmake --build build -j"$(nproc)" \
    && strip build/dpi-sentinel-engine build/dpi-sentinel-server

FROM debian:bookworm-slim AS runtime

ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
    libpcap0.8 \
    libssl3 \
    curl \
    ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 10001 dpi \
    && useradd --uid 10001 --gid dpi --create-home --shell /usr/sbin/nologin dpi

WORKDIR /app
COPY --from=builder /src/build/dpi-sentinel-engine /app/dpi-sentinel-engine
COPY --from=builder /src/build/dpi-sentinel-server /app/dpi-sentinel-server
COPY web /app/web
COPY data/ja3_signatures.json /app/data/ja3_signatures.json
COPY data/samples/combined_demo.pcap /app/data/samples/combined_demo.pcap

RUN mkdir -p /app/uploads /app/slices \
    && chown -R dpi:dpi /app

USER dpi

ENV BIND_HOST=0.0.0.0 \
    BIND_PORT=8080 \
    ENGINE_MODE=demo \
    DEMO_PCAP_PATH=/app/data/samples/combined_demo.pcap \
    JA3_DB_PATH=/app/data/ja3_signatures.json \
    WEB_DIR=/app/web \
    UPLOAD_DIR=/app/uploads \
    SLICE_DIR=/app/slices \
    MAX_UPLOAD_MB=25 \
    MAX_STORAGE_MB=256 \
    SLICE_TTL_MINUTES=60

EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD curl -fsS http://127.0.0.1:8080/api/health || exit 1

CMD ["/app/dpi-sentinel-server"]
