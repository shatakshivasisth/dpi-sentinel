# dpi-sentinel

**Encrypted Traffic Anomaly & Deep Packet Inspection (DPI) Analyzer**

A production-minded **C++20** network telemetry and threat-detection engine featuring lock-free packet capture, strict bounds-checked L2–L7 parsing, bidirectional TCP flow tracking, **JA3 / FoxIO JA4 TLS fingerprinting**, explainable anomaly detectors (DNS Tunneling, ARP Spoofing, Periodic C2 Beaconing), Wireshark-compatible forensic `.pcap` slicing, an embedded **`cpp-httplib` REST + SSE backend**, and a zero-build dark SOC web dashboard.

---

## Architecture

```mermaid
flowchart LR
    SRC["PCAP / Demo Replay / Live NIC"] --> CAP["libpcap Capture Thread"]
    CAP --> RING["Lock-Free SPSC Ring Buffer (zero heap alloc)"]
    RING --> PARSE["Bounds-Checked L2-L4 Parser (Eth, 802.1Q, ARP, IPv4/v6, TCP/UDP/ICMP)"]
    PARSE --> FLOW["5-Tuple TCP Flow Table (state machine, seq/OOO, LRU eviction)"]
    PARSE --> L7["L7 Parsers (DNS QNAME + TLS ClientHello)"]
    L7 --> FP["JA3 / JA4 Fingerprinter (OpenSSL 3 EVP)"]
    FP --> DB["data/ja3_signatures.json"]
    L7 --> DET["Anomaly Detectors (DNS Tunnel, ARP Spoof, C2 Beacon)"]
    FLOW --> DET
    DET --> SLICE["Forensic PCAP Slicer (TTL + Disk Quota)"]
    FLOW --> API["cpp-httplib REST + SSE Server"]
    DET --> API
    SLICE --> API
    API --> NGINX["Nginx (HTTP :80, SSE unbuffered, rate-limit)"]
    NGINX --> UI["SOC Web Dashboard (HTML/CSS/JS + Canvas)"]
```

---

## Key Features

- **Lock-Free Multithreaded Packet Engine (`engine/`)**
  - `capture/`: RAII `libpcap` wrapper supporting offline `.pcap`/`.pcapng`, paced looping Demo Replay, and live interface capture with optional BPF filters.
  - `core/`: Fixed-capacity cache-line-aligned **SPSC ring buffer** with zero-copy slot lambdas, drop accounting, and PPS calculation.
  - `parser/`: Strict bounds-checked reader against `caplen` (never `orig_len`) for Ethernet, stacked 802.1Q/QinQ VLAN tags, ARP, IPv4 (handles padding & fragmentation), IPv6 (with safe extension-header skip), TCP, UDP, ICMP/ICMPv6, DNS (compression-pointer loop protection), and TLS `ClientHello`.
  - `flow/`: Canonical bidirectional 5-tuple TCP flow tracker (`SYN`, `SYN_ACK`, `ESTABLISHED`, `FIN`, `RST`, `CLOSED`), wraparound-safe retransmission/out-of-order tracking, rolling outbound-payload timestamps, and periodic idle + `max_flows` LRU eviction.
- **TLS Fingerprinting (`engine/fingerprint/`)**
  - **JA3**: `SSLVersion,Ciphers,Extensions,EllipticCurves,ECPointFormats` (GREASE excluded), MD5 via OpenSSL `EVP` API.
  - **JA4** (FoxIO spec): `t`/`q` + TLS version + `d`/`i` SNI + 2-digit cipher count + 2-digit extension count + 2-char ALPN, `_`, 12-char SHA-256 of sorted ciphers, `_`, 12-char SHA-256 of sorted extensions (excl. `0000`/`0010`) + wire-order signature algorithms.
  - Local signature lookup (`data/ja3_signatures.json`) labeling common clients and marking unknown hashes as `Unknown`.
- **Explainable Anomaly Detectors (`engine/detector/`)**
  1. **DNS Tunneling**: Shannon entropy threshold, max label/QNAME length, TXT/NULL ratio, and unique subdomain volume in a sliding window.
  2. **ARP Spoofing**: IP→MAC conflict detection (`old_mac`/`new_mac`) and gratuitous ARP storm detection.
  3. **Periodic C2 Beaconing**: Outbound-payload inter-arrival time (IAT) coefficient of variation (`std_dev / mean`) with jitter tolerance (eliminates TCP handshake RTT skew).
- **Forensic PCAP Slicer (`engine/forensics/`)**
  - Bounded rolling packet rings per flow + ARP history exported as Wireshark-compatible `.pcap` files via `pcap_dump_open`/`pcap_dump`.
  - Strict UUID v4 validation (path-traversal safe), hard max-disk quota eviction, and background TTL cleanup thread.
- **Embedded HTTP + SSE Server (`server/`)**
  - `GET /api/health` — uptime, mode, PPS, drops, active flows, RSS memory, disk usage.
  - `GET /api/stats` — KPIs, protocol distribution, alert counts, top JA3/JA4.
  - `GET /api/flows` — searchable & state-filterable flows.
  - `GET /api/alerts` — filterable alerts with evidence JSON and `slice_id`.
  - `GET /events` — Server-Sent Events pushing live telemetry (~1/s) and instant alerts.
  - `POST /api/upload` — `.pcap`/`.pcapng` upload (25 MB limit, magic-byte validation, isolated analysis).
  - `GET /api/slices/:id` — safe `.pcap` slice download.
  - `POST /api/mode` — switches between `demo`, `upload`, and `live` (`X-Admin-Token` required for `live`).
- **Live SOC Web Dashboard (`web/`)**
  - Zero-build HTML5/CSS/Vanilla JS, zero external CDN dependencies, custom Canvas live PPS/alert chart, filterable alerts with slice download, searchable JA3/JA4 flow table, drag-and-drop PCAP upload, SSE Pause/Resume, and Admin Live Mode modal.

---

## Dashboard Screenshots

- **TODO:** Live SOC Overview (KPIs, Canvas Traffic/Alert Chart, Alerts Panel) — capture after public VPS deployment
- **TODO:** Flow & TLS JA3/JA4 Fingerprint Table + PCAP Upload Summary — capture after public VPS deployment

---

## Quick Start (Local Linux / WSL2)

```bash
# Install dependencies (Ubuntu / Debian / Kali)
sudo apt update && sudo apt install -y build-essential cmake pkg-config libpcap-dev libssl-dev tshark python3-scapy

# Configure, build, and run unit tests
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j
ctest --test-dir build --output-on-failure

# Start the live dashboard in Demo Replay mode
BIND_HOST=127.0.0.1 BIND_PORT=8080 ./build/dpi-sentinel-server
# Open http://127.0.0.1:8080
```

## Wireshark / `tshark` Validation

Deterministic `.pcap` fixtures live in `data/samples/` (generated via `scripts/generate_test_pcaps.py`):

```bash
python3 scripts/generate_test_pcaps.py
./scripts/validate_with_wireshark.sh
```

Latest verified cross-validation results:

| Fixture | `tshark` Packets | Engine Packets | DNS Queries | TLS CH/SNI | Alerts Fired |
| --- | ---: | ---: | ---: | ---: | ---: |
| `normal_web.pcap` | 27 | 27 | 3 / 3 | 3 / 3 | 0 |
| `dns_tunnel.pcap` | 12 | 12 | 12 / 12 | 0 / 0 | 1 |
| `arp_spoof.pcap` | 8 | 8 | 0 / 0 | 0 / 0 | 2 |
| `c2_beacon.pcap` | 13 | 13 | 0 / 0 | 1 / 1 | 1 |
| `combined_demo.pcap` | 60 | 60 | 15 / 15 | 4 / 4 | 4 |

All 8 exported forensic `.pcap` slices opened cleanly in `tshark`.

---

## Public HTTP Deployment (VPS Port 80)

See [deploy/DEPLOY.md](deploy/DEPLOY.md) for full instructions covering UFW firewall setup, `.env`, Docker Compose (`restart: unless-stopped`), Nginx reverse proxy on port `80` (with SSE `proxy_buffering off`, rate limiting, `25m` upload cap, and security headers), `systemd` alternative, and UptimeRobot / Better Stack monitoring targeting `http://<PUBLIC_IP>/api/health`.

```bash
cp .env.example .env   # Set ADMIN_TOKEN via: openssl rand -hex 32
docker compose up -d --build
```

---

## Security Model

- **Non-root execution**: Runtime Docker image and `systemd` unit run as dedicated unprivileged user `dpi`.
- **Minimal Linux capabilities**: Live packet capture uses `cap_net_raw,cap_net_admin=eip` / `AmbientCapabilities` solely when explicitly enabled.
- **No hardcoded secrets**: Configured through environment variables / `.env` (gitignored); `.env.example` provides safe placeholders.
- **Token-gated live mode**: `POST /api/mode` with `mode=live` requires `X-Admin-Token` validated via constant-time comparison.
- **Upload & path-traversal safety**: Strict 25 MB upload limit, PCAP/PCAPNG magic-byte validation, temp file cleanup after analysis, strict UUID v4 validation + `weakly_canonical` boundary check on `/api/slices/:id`.
- **Bounded memory & disk**: Fixed ring capacity, periodic flow idle + `max_flows` LRU eviction, bounded alert/timestamp buffers, TTL cleanup thread, and hard disk quota.

---

## Resume Bullets

- **Engineered `dpi-sentinel`**, a multithreaded **C++20** Deep Packet Inspection & anomaly-detection engine using `libpcap`, a cache-line-aligned lock-free **SPSC ring buffer**, and strict bounds-checked L2–L7 parsers (Ethernet/802.1Q/ARP, IPv4/IPv6, TCP/UDP/ICMP, DNS, TLS `ClientHello`).
- **Implemented JA3 & FoxIO JA4 TLS fingerprinting** via OpenSSL 3 `EVP` API alongside a canonical bidirectional 5-tuple TCP flow tracker with retransmission/out-of-order accounting and idle/LRU eviction.
- **Built explainable threat detectors** for DNS tunneling (Shannon entropy, label length, TXT ratio), ARP spoofing (IP→MAC conflicts & gratuitous storms), and periodic C2 beaconing (outbound-payload IAT CV with jitter tolerance), automatically exporting Wireshark-verified `.pcap` forensic slices with TTL & disk-quota enforcement.
- **Delivered a live SOC web dashboard & deployment stack** powered by an embedded `cpp-httplib` REST/SSE backend (~18 MB RSS), Nginx HTTP reverse proxy (unbuffered SSE, rate limiting, security headers), non-root multi-stage Docker Compose, hardened `systemd` unit, and GitHub Actions CI validated against `tshark`.

---

## Milestones

- `v0.1.0` — `libpcap` capture, lock-free SPSC ring buffer, bounds-checked L2–L4 parser
- `v0.2.0` — DNS & TLS `ClientHello` parsers, TCP flow table with eviction, JA3/JA4 fingerprinting
- `v0.3.0` — DNS tunnel / ARP spoof / C2 beacon detectors, forensic PCAP slicer, Scapy fixtures, `tshark` validation
- `v0.4.0` — `cpp-httplib` REST/SSE server & zero-build dark SOC web dashboard
- `v1.0.0` — Multi-stage non-root Docker, Nginx HTTP :80 config, `systemd` unit, `DEPLOY.md`, CI workflow, `README.md`
