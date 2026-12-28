#!/usr/bin/env python3
"""Deterministic PCAP fixture generator for dpi-sentinel.

Generates reproducible fixtures in data/samples/:
  - normal_web.pcap     Valid TCP handshakes, TLS 1.3 ClientHellos, standard DNS A queries
  - dns_tunnel.pcap     High-entropy base32/hex subdomain queries + TXT bursts
  - arp_spoof.pcap      Conflicting IP->MAC replies + gratuitous ARP storm
  - c2_beacon.pcap      Periodic outbound HTTPS beacons with realistic slight jitter
  - combined_demo.pcap  Time-ordered blend used by Demo Replay mode
"""

from __future__ import annotations

import base64
import os
import random
import struct
from pathlib import Path

from scapy.all import ARP, DNS, DNSQR, DNSRR, Ether, IP, Raw, TCP, UDP, wrpcap

OUT_DIR = Path(__file__).resolve().parent.parent / "data" / "samples"
BASE_TS = 1735400000.0  # Fixed epoch for deterministic PCAP timestamps

CLIENT_MAC = "02:42:ac:11:00:10"
GATEWAY_MAC = "02:42:ac:11:00:01"
ATTACKER_MAC = "de:ad:be:ef:00:66"
CLIENT_IP = "192.168.10.25"
GATEWAY_IP = "192.168.10.1"
DNS_IP = "8.8.8.8"


def _tls_ext(ext_type: int, body: bytes) -> bytes:
    return struct.pack("!HH", ext_type, len(body)) + body


def build_tls_client_hello(
    sni_host: str,
    alpn_list: list[str],
    ciphers: list[int],
    include_grease: bool = True,
    tls13: bool = True,
) -> bytes:
    exts = bytearray()
    if include_grease:
        exts += _tls_ext(0x0A0A, b"")

    if sni_host:
        host_b = sni_host.encode("ascii")
        sni_body = struct.pack("!HBH", len(host_b) + 3, 0x00, len(host_b)) + host_b
        exts += _tls_ext(0x0000, sni_body)

    groups = ([0x1A1A] if include_grease else []) + [0x001D, 0x0017, 0x0018]
    exts += _tls_ext(0x000A, struct.pack("!H", len(groups) * 2) + struct.pack(f"!{len(groups)}H", *groups))
    exts += _tls_ext(0x000B, b"\x01\x00")

    if alpn_list:
        proto_bytes = b"".join(bytes([len(p)]) + p.encode("ascii") for p in alpn_list)
        exts += _tls_ext(0x0010, struct.pack("!H", len(proto_bytes)) + proto_bytes)

    sigalgs = [0x0403, 0x0804, 0x0401, 0x0503, 0x0805]
    exts += _tls_ext(0x000D, struct.pack("!H", len(sigalgs) * 2) + struct.pack(f"!{len(sigalgs)}H", *sigalgs))

    if tls13:
        versions = ([0x2A2A] if include_grease else []) + [0x0304, 0x0303]
        exts += _tls_ext(0x002B, struct.pack("!B", len(versions) * 2) + struct.pack(f"!{len(versions)}H", *versions))

    cipher_list = ([0x0A0A] if include_grease else []) + ciphers
    ch_body = (
        struct.pack("!H", 0x0303)
        + bytes([0x42] * 32)
        + b"\x00"
        + struct.pack("!H", len(cipher_list) * 2)
        + struct.pack(f"!{len(cipher_list)}H", *cipher_list)
        + b"\x01\x00"
        + struct.pack("!H", len(exts))
        + bytes(exts)
    )
    hs = b"\x01" + len(ch_body).to_bytes(3, "big") + ch_body
    return b"\x16\x03\x01" + struct.pack("!H", len(hs)) + hs


def build_tls_server_hello(cipher: int = 0x1301) -> bytes:
    """Builds a minimal valid TLS 1.2 ServerHello record (avoids Wireshark malformed warnings)."""
    sh_body = (
        struct.pack("!H", 0x0303)   # Server version TLS 1.2
        + bytes([0x24] * 32)        # 32-byte deterministic random
        + b"\x00"                   # Session ID length = 0
        + struct.pack("!H", cipher) # Chosen cipher suite
        + b"\x00"                   # Compression method = null
    )
    hs = b"\x02" + len(sh_body).to_bytes(3, "big") + sh_body
    return b"\x16\x03\x03" + struct.pack("!H", len(hs)) + hs


def _stamp(pkt, ts: float):
    pkt.time = ts
    return pkt


def make_normal_web(t0: float) -> list:
    pkts = []
    t = t0

    # Standard DNS A queries + responses
    for i, domain in enumerate(["github.com", "example.com", "docs.python.org"]):
        sport = 52000 + i
        q = Ether(src=CLIENT_MAC, dst=GATEWAY_MAC) / IP(src=CLIENT_IP, dst=DNS_IP) / UDP(
            sport=sport, dport=53
        ) / DNS(id=0x100 + i, rd=1, qd=DNSQR(qname=domain, qtype="A"))
        r = Ether(src=GATEWAY_MAC, dst=CLIENT_MAC) / IP(src=DNS_IP, dst=CLIENT_IP) / UDP(
            sport=53, dport=sport
        ) / DNS(
            id=0x100 + i,
            qr=1,
            rd=1,
            ra=1,
            qd=DNSQR(qname=domain, qtype="A"),
            an=DNSRR(rrname=domain, type="A", rdata=f"93.184.216.{30 + i}"),
        )
        pkts.append(_stamp(q, t))
        t += 0.015
        pkts.append(_stamp(r, t))
        t += 0.025

    # Clean HTTPS sessions with realistic TLS 1.3 ClientHellos
    sessions = [
        ("93.184.216.34", 54100, "example.com", ["h2", "http/1.1"], [0x1301, 0x1302, 0x1303, 0xC02F], True),
        ("140.82.121.3", 54101, "github.com", ["h2"], [0x1301, 0x1303, 0xC02B, 0xC02F], True),
        ("151.101.1.69", 54102, "docs.python.org", ["http/1.1"], [0xC02F, 0xC030, 0x009C], False),
    ]
    for dst_ip, sport, sni, alpn, ciphers, is_t13 in sessions:
        hello = build_tls_client_hello(sni, alpn, ciphers, include_grease=is_t13, tls13=is_t13)
        pkts.append(_stamp(Ether(src=CLIENT_MAC, dst=GATEWAY_MAC) / IP(src=CLIENT_IP, dst=dst_ip) / TCP(sport=sport, dport=443, flags="S", seq=1000), t))
        t += 0.010
        pkts.append(_stamp(Ether(src=GATEWAY_MAC, dst=CLIENT_MAC) / IP(src=dst_ip, dst=CLIENT_IP) / TCP(sport=443, dport=sport, flags="SA", seq=2000, ack=1001), t))
        t += 0.010
        pkts.append(_stamp(Ether(src=CLIENT_MAC, dst=GATEWAY_MAC) / IP(src=CLIENT_IP, dst=dst_ip) / TCP(sport=sport, dport=443, flags="A", seq=1001, ack=2001), t))
        t += 0.008
        pkts.append(_stamp(Ether(src=CLIENT_MAC, dst=GATEWAY_MAC) / IP(src=CLIENT_IP, dst=dst_ip) / TCP(sport=sport, dport=443, flags="PA", seq=1001, ack=2001) / Raw(hello), t))
        t += 0.020
        srv_hello = build_tls_server_hello(ciphers[0])
        pkts.append(_stamp(Ether(src=GATEWAY_MAC, dst=CLIENT_MAC) / IP(src=dst_ip, dst=CLIENT_IP) / TCP(sport=443, dport=sport, flags="PA", seq=2001, ack=1001 + len(hello)) / Raw(srv_hello), t))
        t += 0.030
        pkts.append(_stamp(Ether(src=CLIENT_MAC, dst=GATEWAY_MAC) / IP(src=CLIENT_IP, dst=dst_ip) / TCP(sport=sport, dport=443, flags="FA", seq=1001 + len(hello), ack=2001 + len(srv_hello)), t))
        t += 0.010
        pkts.append(_stamp(Ether(src=GATEWAY_MAC, dst=CLIENT_MAC) / IP(src=dst_ip, dst=CLIENT_IP) / TCP(sport=443, dport=sport, flags="FA", seq=2001 + len(srv_hello), ack=1002 + len(hello)), t))
        t += 0.15

    return pkts


def make_dns_tunnel(t0: float, rng: random.Random) -> list:
    pkts = []
    t = t0
    base_domain = "tun.evil-c2.example"

    for i in range(12):
        raw = bytes(rng.randrange(0, 256) for _ in range(22))
        encoded = base64.b32encode(raw).decode("ascii").rstrip("=").lower()
        qname = f"{encoded}.{base_domain}"
        qtype = "TXT" if (i % 2 == 0) else "A"
        pkt = Ether(src=CLIENT_MAC, dst=GATEWAY_MAC) / IP(src=CLIENT_IP, dst=DNS_IP) / UDP(
            sport=55000 + i, dport=53
        ) / DNS(id=0x2000 + i, rd=1, qd=DNSQR(qname=qname, qtype=qtype))
        pkts.append(_stamp(pkt, t))
        t += 0.35

    return pkts


def make_arp_spoof(t0: float) -> list:
    pkts = []
    t = t0

    # Legitimate gateway ARP announcement
    legit = Ether(src=GATEWAY_MAC, dst=CLIENT_MAC) / ARP(
        op=2, hwsrc=GATEWAY_MAC, psrc=GATEWAY_IP, hwdst=CLIENT_MAC, pdst=CLIENT_IP
    )
    pkts.append(_stamp(legit, t))
    t += 0.5

    # Spoofed conflicting ARP reply claiming gateway IP belongs to ATTACKER_MAC
    spoof = Ether(src=ATTACKER_MAC, dst=CLIENT_MAC) / ARP(
        op=2, hwsrc=ATTACKER_MAC, psrc=GATEWAY_IP, hwdst=CLIENT_MAC, pdst=CLIENT_IP
    )
    pkts.append(_stamp(spoof, t))
    t += 0.3

    # Gratuitous ARP storm from ATTACKER_MAC
    for _ in range(6):
        garp = Ether(src=ATTACKER_MAC, dst="ff:ff:ff:ff:ff:ff") / ARP(
            op=2, hwsrc=ATTACKER_MAC, psrc=GATEWAY_IP, hwdst="ff:ff:ff:ff:ff:ff", pdst=GATEWAY_IP
        )
        pkts.append(_stamp(garp, t))
        t += 0.25

    return pkts


def make_c2_beacon(t0: float, rng: random.Random) -> list:
    pkts = []
    t = t0
    c2_ip = "203.0.113.55"
    sport = 49152

    hello = build_tls_client_hello(
        "sync-metrics.cdn-update.invalid", ["http/1.1"], [0xC02F, 0x009C], include_grease=False, tls13=False
    )
    seq = 5000
    ack = 9000

    # Initial handshake
    pkts.append(_stamp(Ether(src=CLIENT_MAC, dst=GATEWAY_MAC) / IP(src=CLIENT_IP, dst=c2_ip) / TCP(sport=sport, dport=443, flags="S", seq=seq), t))
    seq += 1
    t += 0.015
    pkts.append(_stamp(Ether(src=GATEWAY_MAC, dst=CLIENT_MAC) / IP(src=c2_ip, dst=CLIENT_IP) / TCP(sport=443, dport=sport, flags="SA", seq=ack, ack=seq), t))
    ack += 1
    t += 0.015
    pkts.append(_stamp(Ether(src=CLIENT_MAC, dst=GATEWAY_MAC) / IP(src=CLIENT_IP, dst=c2_ip) / TCP(sport=sport, dport=443, flags="PA", seq=seq, ack=ack) / Raw(hello), t))
    seq += len(hello)

    # 10 periodic outbound beacons (~1.0s interval with +/- 6% jitter)
    for i in range(10):
        interval = 1.0 + rng.uniform(-0.06, 0.06)
        t += interval
        payload = f"POST /beacon HTTP/1.1\r\nX-Seq: {i}\r\n\r\n".encode("ascii")
        pkts.append(
            _stamp(
                Ether(src=CLIENT_MAC, dst=GATEWAY_MAC)
                / IP(src=CLIENT_IP, dst=c2_ip)
                / TCP(sport=sport, dport=443, flags="PA", seq=seq, ack=ack)
                / Raw(payload),
                t,
            )
        )
        seq += len(payload)

    return pkts


def main() -> None:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    rng = random.Random(20261228)

    normal = make_normal_web(BASE_TS)
    dns_tun = make_dns_tunnel(BASE_TS + 2.0, rng)
    arp_sp = make_arp_spoof(BASE_TS + 3.0)
    c2_bcn = make_c2_beacon(BASE_TS + 4.0, rng)

    combined = sorted(normal + dns_tun + arp_sp + c2_bcn, key=lambda p: float(p.time))

    fixtures = {
        "normal_web.pcap": normal,
        "dns_tunnel.pcap": dns_tun,
        "arp_spoof.pcap": arp_sp,
        "c2_beacon.pcap": c2_bcn,
        "combined_demo.pcap": combined,
    }
    for name, packets in fixtures.items():
        path = OUT_DIR / name
        wrpcap(str(path), packets)
        print(f"Wrote {path.name}: {len(packets)} packets ({os.path.getsize(path)} bytes)")


if __name__ == "__main__":
    main()
