#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ENGINE="${ENGINE:-${REPO_ROOT}/build/dpi-sentinel-engine}"
SAMPLES_DIR="${REPO_ROOT}/data/samples"
TMP_SLICES="$(mktemp -d /tmp/dpi_slices_validate.XXXXXX)"
chmod 755 "${TMP_SLICES}"
trap 'rm -rf "${TMP_SLICES}"' EXIT

if ! command -v tshark >/dev/null 2>&1; then
    echo "ERROR: tshark is not installed. Install with: sudo apt install -y tshark" >&2
    exit 1
fi

if [[ ! -x "${ENGINE}" ]]; then
    echo "ERROR: Engine binary not found at ${ENGINE}. Build first with CMake." >&2
    exit 1
fi

echo "=== Wireshark / tshark Cross-Validation ==="
echo "TShark: $(tshark --version | head -n 1)"
echo "Engine: ${ENGINE}"
echo "Samples: ${SAMPLES_DIR}"
echo

FAILURES=0

for pcap in "${SAMPLES_DIR}/normal_web.pcap" \
            "${SAMPLES_DIR}/dns_tunnel.pcap" \
            "${SAMPLES_DIR}/arp_spoof.pcap" \
            "${SAMPLES_DIR}/c2_beacon.pcap" \
            "${SAMPLES_DIR}/combined_demo.pcap"; do
    name="$(basename "${pcap}")"
    # Stream PCAPs via stdin (-r -) so tshark works even under strict Ubuntu AppArmor profiles.
    tshark_count="$(tshark -r - < "${pcap}" | wc -l | tr -d ' ')"
    tshark_tcp_streams="$({ tshark -r - -T fields -e tcp.stream < "${pcap}" | grep -E '^[0-9]+$' | sort -u | wc -l | tr -d ' '; } || true)"
    tshark_sni_count="$({ tshark -r - -Y "tls.handshake.type == 1" -T fields -e tls.handshake.extensions_server_name < "${pcap}" | grep -c . ; } || true)"
    tshark_arp_count="$(tshark -r - -Y "arp" < "${pcap}" | wc -l | tr -d ' ')"
    tshark_dns_q="$(tshark -r - -Y "dns.flags.response == 0" < "${pcap}" | wc -l | tr -d ' ')"

    engine_out="$("${ENGINE}" --pcap "${pcap}" --ja3-db "${REPO_ROOT}/data/ja3_signatures.json" --slice-dir "${TMP_SLICES}")"
    eng_parsed="$(echo "${engine_out}" | awk '/parsed_ok:/{print $2}')"
    eng_arp="$(echo "${engine_out}" | awk '/arp:/{print $2}')"
    eng_dns_q="$(echo "${engine_out}" | awk '/dns_queries:/{print $2}')"
    eng_tls="$(echo "${engine_out}" | awk '/tls_client_hellos:/{print $2}')"
    eng_alerts="$(echo "${engine_out}" | awk '/alerts_total:/{print $2}')"

    echo "File: ${name}"
    echo "  Packets:      tshark=${tshark_count}  engine=${eng_parsed}"
    echo "  ARP frames:   tshark=${tshark_arp_count}  engine=${eng_arp}"
    echo "  DNS queries:  tshark=${tshark_dns_q}  engine=${eng_dns_q}"
    echo "  TLS CH/SNI:   tshark=${tshark_sni_count}  engine=${eng_tls}"
    echo "  TCP streams:  tshark=${tshark_tcp_streams}"
    echo "  Alerts fired: ${eng_alerts}"

    if [[ "${tshark_count}" != "${eng_parsed}" || \
          "${tshark_arp_count}" != "${eng_arp}" || \
          "${tshark_dns_q}" != "${eng_dns_q}" || \
          "${tshark_sni_count}" != "${eng_tls}" ]]; then
        echo "  [MISMATCH] Counts differ for ${name}!" >&2
        FAILURES=$((FAILURES + 1))
    else
        echo "  [OK] Counts match tshark exactly."
    fi

    # Check expected anomaly alerts on malicious fixtures
    if [[ "${name}" == "normal_web.pcap" && "${eng_alerts}" -ne 0 ]]; then
        echo "  [WARN] Unexpected alerts on normal_web.pcap (${eng_alerts})" >&2
    fi
    if [[ ( "${name}" == "dns_tunnel.pcap" || "${name}" == "arp_spoof.pcap" || "${name}" == "c2_beacon.pcap" || "${name}" == "combined_demo.pcap" ) && "${eng_alerts}" -lt 1 ]]; then
        echo "  [FAIL] Expected >=1 alert on ${name}, got ${eng_alerts}!" >&2
        FAILURES=$((FAILURES + 1))
    fi
    echo
done

echo "=== Verifying Exported Forensic PCAP Slices with tshark ==="
SLICE_COUNT=0
for slice in "${TMP_SLICES}"/*.pcap; do
    [[ -e "${slice}" ]] || continue
    SLICE_COUNT=$((SLICE_COUNT + 1))
    scount="$(tshark -r - < "${slice}" | wc -l | tr -d ' ')"
    echo "  $(basename "${slice}"): ${scount} packets"
    if [[ "${scount}" -lt 1 ]]; then
        echo "  [FAIL] Empty or unreadable slice: ${slice}" >&2
        FAILURES=$((FAILURES + 1))
    fi
done

echo
echo "Validated ${SLICE_COUNT} exported slice(s)."
if [[ "${SLICE_COUNT}" -lt 1 ]]; then
    echo "ERROR: No forensic slices were exported!" >&2
    FAILURES=$((FAILURES + 1))
fi

if [[ "${FAILURES}" -ne 0 ]]; then
    echo "Validation FAILED with ${FAILURES} issue(s)." >&2
    exit 1
fi
echo "ALL Wireshark cross-validation checks PASSED."
