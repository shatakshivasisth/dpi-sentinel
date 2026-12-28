# dpi-sentinel Implementation Plan

**Encrypted Traffic Anomaly & Deep Packet Inspection (DPI) Analyzer**

Tracks sequential progress from Phase 1 through Phase 5.

---

## Repository Bootstrap
- [x] Initialize Git repository on `main`
- [x] Verify `user.name` / `user.email`
- [x] Create `.gitignore` (ignoring `build/`, `.env`, `uploads/`, `slices/`, `.venv/`, `*.o`, `*.log`, `*.pcap`, `*.pcapng` while allowing `!data/samples/*.pcap` and `!data/samples/*.pcapng`)
- [x] Create `.gitattributes` (enforce LF endings for Linux/WSL compatibility)
- [x] Create `.env.example` with documented environment variables
- [x] Create `docs/PLAN.md`
- [x] Bootstrap commit: `chore: initialize dpi-sentinel repo structure and docs/PLAN.md`

---

## Phase 1 — Core Engine Scaffolding, Capture, Ring Buffer & L2–L4 Parser (`v0.1.0`)
- [x] CMake project scaffolding (`C++20`, `-Wall -Wextra -Wpedantic`, CTest)
- [x] `engine/core/packet.hpp` — fixed-size `RawPacket` slot with zero heap allocation on hot path
- [x] `engine/core/spsc_ring_buffer.hpp` — lock-free bounded SPSC ring buffer with drop counter & PPS stats
- [x] `engine/parser/net_types.hpp` — L2 (Ethernet, 802.1Q VLAN, ARP), L3 (IPv4, IPv6 basic), L4 (TCP, UDP, ICMP) structs
- [x] `engine/parser/packet_parser.{hpp,cpp}` — strict bounds-checked reader against `caplen`
- [x] `engine/capture/pcap_capture.{hpp,cpp}` — `libpcap` wrapper (offline PCAP/PCAPNG, paced looping demo replay, live capture)
- [x] `engine/main.cpp` — Phase 1 multithreaded capture-to-parser CLI runner
- [x] `tests/test_spsc_ring_buffer.cpp` — FIFO, wraparound, overflow drops, multithreaded concurrency
- [x] `tests/test_packet_parser.cpp` — Ethernet/VLAN/ARP/IPv4/IPv6/TCP/UDP/ICMP & malformed/truncated safety
- [x] Build & verify with `ctest` in WSL2 Kali Linux (`libpcap-dev`, `libssl-dev`) — 2/2 tests passing, 0 warnings
- [x] Commit `feat(engine): add libpcap capture, SPSC ring buffer, and L2-L4 parser` & tag `v0.1.0`

---

## Phase 2 — L7 Parsers, TCP Flow Table & JA3/JA4 Fingerprinting (`v0.2.0`)
- [x] DNS L7 parser (header, QNAME with compression loop protection, QTYPE/TXT/NULL, RCODE)
- [x] TLS `ClientHello` record & handshake parser (version, cipher suites, extensions, SNI, supported groups, EC point formats, ALPN, signature algorithms)
- [x] 5-tuple TCP flow table with lightweight state machine (`SYN`, `SYN_ACK`, `ESTABLISHED`, `FIN`, `RST`), seq/retransmission & out-of-order tracking, bytes/packets, rolling timestamps, periodic idle/max-table eviction
- [x] JA3 calculation (exclude GREASE `0x?a?a`, MD5 via OpenSSL `EVP` API)
- [x] JA4 calculation (FoxIO spec: `t`/`q` + TLS version + `d`/`i` + cipher count + ext count + ALPN + 12-char SHA-256 sorted ciphers + 12-char SHA-256 sorted exts/sigalgs; exclude GREASE, SNI `0000`, ALPN `0010`)
- [x] `data/ja3_signatures.json` local lookup map with `Unknown` fallback
- [x] Unit tests for DNS, TLS `ClientHello`, TCP flow states/eviction, JA3 & JA4 known vectors (`ctest` 5/5 passing)
- [x] Commit `feat(tls): add TCP stream tracking and JA3/JA4 fingerprinting` & tag `v0.2.0`

---

## Phase 3 — Anomaly Detectors, Forensic PCAP Slicer & Test Fixtures (`v0.3.0`)
- [x] DNS Tunneling detector (Shannon entropy, label/QNAME length, TXT/NULL ratio, unique subdomains/window)
- [x] ARP Spoofing detector (IP→MAC conflict detection, gratuitous ARP storm detection)
- [x] Periodic C2 Beaconing detector (rolling outbound-payload IAT analysis, low CV `std_dev / mean`, jitter tolerance, min samples)
- [x] Forensic PCAP slicer (`pcap_dump_open`/`pcap_dump`, bounded rolling packet ring per flow, background TTL cleanup thread, max disk quota)
- [x] `scripts/generate_test_pcaps.py` (Scapy) generating deterministic fixtures in `data/samples/`: `normal_web.pcap`, `dns_tunnel.pcap`, `arp_spoof.pcap`, `c2_beacon.pcap`, `combined_demo.pcap`
- [x] `scripts/validate_with_wireshark.sh` validating counts/fields and exported slices with `tshark` (all 5 fixtures + 8 slices PASSED)
- [x] Unit tests for DNS entropy, ARP conflicts, C2 IAT CV, and slice export (`ctest` 7/7 passing)
- [x] Commit `feat(detector): add DNS tunnel, ARP spoof, C2 beacon rules and pcap slicer` & tag `v0.3.0`

---

## Phase 4 — Embedded HTTP/SSE Backend & Live SOC Dashboard (`v0.4.0`)
- [x] `cpp-httplib` integrated via CMake `FetchContent` pinned to release tag `v0.18.3`
- [x] REST & SSE endpoints: `/api/health`, `/api/stats`, `/api/flows`, `/api/alerts`, `/events`, `POST /api/upload`, `GET /api/slices/:id`, `POST /api/mode` (`X-Admin-Token` gated for `live`)
- [x] Static serving from `web/` with security headers (`X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`)
- [x] Zero-build-step dark SOC UI (`web/index.html`, `web/styles.css`, `web/app.js`, custom zero-CDN HTML5 Canvas time-series chart)
- [x] Header bar, KPI strip, traffic/alert chart, filterable Alerts Panel with slice download, searchable Flow/TLS Table, drag-and-drop PCAP upload, Admin live-mode modal
- [x] Integration smoke tests against live running server (all endpoints, SSE, upload magic-byte check, `tshark`-verified slice download, 401 auth gate, path traversal block)
- [x] Commit `feat(web): add cpp-httplib REST/SSE backend and live telemetry dashboard` & tag `v0.4.0`

---

## Phase 5 — Public HTTP Deployment, CI & Documentation (`v1.0.0`)
- [x] Multi-stage `Dockerfile` (non-root user `dpi`, UID `10001`) + `.dockerignore`
- [x] `docker-compose.yml` (`dpi-engine` + `nginx` on public HTTP port `80`, SSE `proxy_buffering off`, rate limiting, `25m` upload cap, security headers, `restart: unless-stopped`, resource caps)
- [x] `deploy/dpi-sentinel.service` systemd unit with `AmbientCapabilities=CAP_NET_RAW CAP_NET_ADMIN`, `NoNewPrivileges=true`, `MemoryMax=512M`
- [x] `deploy/DEPLOY.md` VPS port 80 deployment & UptimeRobot/Better Stack guide
- [x] `.github/workflows/ci.yml` CMake build + `ctest` + sample PCAP `tshark` smoke check
- [x] Comprehensive `README.md` with Mermaid architecture diagram, validation steps, security notes, TODO screenshot slots, and resume bullets
- [x] Commit `chore(deploy): add Docker, Nginx HTTP port 80 config, systemd unit, and CI` & tag `v1.0.0`

---

## Verification Notes
- Bootstrap environment checked on Windows + WSL2 Kali Linux (`g++ 14.3.0`, `cmake 4.3.4`, `make`, `git`, `python3`).
- Installed dev/validation tools in WSL2 Kali Linux: `libpcap 1.11.0`, `openssl 3.6.5`, `tshark 4.6.10`, `scapy 2.8.0`.
- Phase 1 (`v0.1.0`): Built cleanly with `-Wall -Wextra -Wpedantic -Wshadow -Wconversion -Wsign-conversion` (0 warnings); `ctest` 2/2 passing; end-to-end `--pcap` smoke test verified.
- Phase 2 (`v0.2.0`): Built cleanly with OpenSSL `3.6.5` `EVP` API (0 warnings); `ctest` 5/5 passing; fixed `FlowTable::update` `max_flows` off-by-one eviction bug caught by unit tests; end-to-end DNS/TLS/JA3/JA4 PCAP smoke test verified; pushed to GitHub.
- Phase 3 (`v0.3.0`): Built cleanly (0 warnings); `ctest` 7/7 passing; separated outbound-payload `beacon_timestamps_us` so TCP handshake RTTs never skew C2 IAT CV; `scripts/validate_with_wireshark.sh` PASSED 100% across all 5 deterministic fixtures and 8 exported forensic `.pcap` slices; pushed to GitHub.
- Phase 4 (`v0.4.0`): Integrated `cpp-httplib` `v0.18.3` via `FetchContent`; built cleanly (0 warnings); `ctest` 7/7 passing; live integration smoke tests passed on `/`, `/api/health` (17.97 MB RSS), `/api/stats`, `/api/flows`, `/api/alerts`, `/events` (SSE instant alert + telemetry), `/api/upload` (PCAP accepted, fake rejected 400), `/api/slices/:id` (`tshark`-verified download, traversal blocked 404), and `/api/mode` (401 without valid `X-Admin-Token`); pushed to GitHub.
- Phase 5 (`v1.0.0`): Added multi-stage non-root `Dockerfile`, `.dockerignore`, `docker-compose.yml`, `deploy/nginx/dpi-sentinel.conf`, `deploy/dpi-sentinel.service`, `deploy/DEPLOY.md`, `.github/workflows/ci.yml`, and `README.md`; verified YAML syntax (`pyyaml`), `ctest` (7/7), and `scripts/validate_with_wireshark.sh` (all 5 fixtures + 8 exported slices PASSED). Docker/Nginx CLI were not active in WSL2 so live container build is ready to run on VPS or with Docker Desktop WSL integration enabled.
