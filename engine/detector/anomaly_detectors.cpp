#include "detector/anomaly_detectors.hpp"

#include <algorithm>
#include <array>
#include <cmath>
#include <cstdio>
#include <sstream>

namespace dpi {
namespace {

std::string json_escape(const std::string& input) {
    std::string out;
    out.reserve(input.size());
    for (char ch : input) {
        switch (ch) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default: out.push_back(ch); break;
        }
    }
    return out;
}

std::string fmt_double(double v, int precision = 3) {
    char buf[64]{};
    std::snprintf(buf, sizeof(buf), "%.*f", precision, v);
    return std::string(buf);
}

bool is_private_ipv4(const IpAddress& ip) noexcept {
    if (ip.is_v6) {
        return false;
    }
    const uint8_t b0 = ip.bytes[0];
    const uint8_t b1 = ip.bytes[1];
    return (b0 == 10) ||
           (b0 == 172 && b1 >= 16 && b1 <= 31) ||
           (b0 == 192 && b1 == 168) ||
           (b0 == 127);
}

}  // namespace

// ======================== DnsTunnelDetector ========================

DnsTunnelDetector::DnsTunnelDetector(DnsTunnelConfig config)
    : config_(config) {}

void DnsTunnelDetector::reset() noexcept {
    domains_.clear();
}

double DnsTunnelDetector::shannon_entropy(std::string_view text) noexcept {
    if (text.empty()) {
        return 0.0;
    }
    std::array<std::size_t, 256> freq{};
    for (char ch : text) {
        ++freq[static_cast<unsigned char>(ch)];
    }
    const double n = static_cast<double>(text.size());
    double entropy = 0.0;
    for (std::size_t count : freq) {
        if (count == 0) {
            continue;
        }
        const double p = static_cast<double>(count) / n;
        entropy -= p * std::log2(p);
    }
    return entropy;
}

std::size_t DnsTunnelDetector::max_label_length(std::string_view qname) noexcept {
    std::size_t max_len = 0;
    std::size_t cur = 0;
    for (char ch : qname) {
        if (ch == '.') {
            max_len = std::max(max_len, cur);
            cur = 0;
        } else {
            ++cur;
        }
    }
    return std::max(max_len, cur);
}

std::optional<Alert> DnsTunnelDetector::inspect(const DnsMessage& dns,
                                                const std::string& src_ip,
                                                const std::string& dst_ip,
                                                uint16_t src_port,
                                                uint16_t dst_port,
                                                uint64_t timestamp_us) {
    if (!dns.ok() || dns.is_response) {
        return std::nullopt;
    }
    const DnsQuestion* q = dns.primary_question();
    if (q == nullptr || q->qname.empty()) {
        return std::nullopt;
    }

    const std::string base = DnsParser::extract_base_domain(q->qname);
    const std::string sub = DnsParser::extract_subdomain(q->qname);
    const bool is_txt_or_null = (q->qtype == kDnsTypeTxt || q->qtype == kDnsTypeNull);

    if (domains_.size() >= config_.max_tracked_domains &&
        domains_.find(base) == domains_.end()) {
        domains_.erase(domains_.begin());
    }

    DomainWindow& win = domains_[base];
    while (!win.records.empty() &&
           timestamp_us > win.records.front().ts_us &&
           (timestamp_us - win.records.front().ts_us) > config_.window_us) {
        win.records.pop_front();
    }
    win.records.push_back(QueryRecord{timestamp_us, sub, is_txt_or_null});

    // Compute entropy on subdomain without dots for clean label randomness signal.
    std::string sub_nodots;
    sub_nodots.reserve(sub.size());
    for (char ch : sub) {
        if (ch != '.') {
            sub_nodots.push_back(ch);
        }
    }
    const double entropy = shannon_entropy(sub_nodots);
    const std::size_t max_lbl = max_label_length(q->qname);
    const std::size_t total_q = win.records.size();

    std::size_t txt_null_count = 0;
    std::unordered_set<std::string> unique_subs;
    for (const auto& rec : win.records) {
        if (rec.is_txt_or_null) {
            ++txt_null_count;
        }
        if (!rec.subdomain.empty()) {
            unique_subs.insert(rec.subdomain);
        }
    }
    const double txt_ratio =
        total_q > 0 ? static_cast<double>(txt_null_count) / static_cast<double>(total_q) : 0.0;

    int signals = 0;
    std::vector<std::string> reasons;
    double score = 0.0;

    if (sub_nodots.size() >= config_.min_subdomain_len && entropy >= config_.entropy_threshold) {
        ++signals;
        score += 35.0;
        reasons.push_back("high subdomain entropy (" + fmt_double(entropy, 2) + " bits/char)");
    }
    if (max_lbl >= config_.max_label_len || q->qname.size() >= config_.max_qname_len) {
        ++signals;
        score += 20.0;
        reasons.push_back("oversized DNS name/label (" + std::to_string(q->qname.size()) + "B)");
    }
    if (total_q >= config_.min_domain_queries && txt_ratio >= config_.txt_null_ratio_threshold) {
        ++signals;
        score += 25.0;
        reasons.push_back("elevated TXT/NULL ratio (" + fmt_double(txt_ratio * 100.0, 1) + "%)");
    }
    if (unique_subs.size() >= config_.unique_subdomain_threshold) {
        ++signals;
        score += 20.0;
        reasons.push_back("high unique subdomain volume (" + std::to_string(unique_subs.size()) + ")");
    }

    // Trigger when at least 2 independent signals fire (or extreme single high-entropy long query).
    const bool extreme_entropy =
        sub_nodots.size() >= 28 && entropy >= (config_.entropy_threshold + 0.5);
    if (signals < 2 && !extreme_entropy) {
        return std::nullopt;
    }

    if (win.alerted && timestamp_us >= win.last_alert_us &&
        (timestamp_us - win.last_alert_us) < config_.cooldown_us) {
        return std::nullopt;
    }

    win.alerted = true;
    win.last_alert_us = timestamp_us;
    score = std::min(100.0, score + (extreme_entropy ? 15.0 : 0.0));

    std::string reason_str;
    for (std::size_t i = 0; i < reasons.size(); ++i) {
        if (i > 0) reason_str += "; ";
        reason_str += reasons[i];
    }

    Alert alert;
    alert.type = AlertType::DnsTunneling;
    alert.severity = score >= 80.0 ? AlertSeverity::Critical
                     : score >= 60.0 ? AlertSeverity::High
                                     : AlertSeverity::Medium;
    alert.score = score;
    alert.title = "Potential DNS Tunneling to " + base;
    alert.reason = reason_str;
    alert.src_ip = src_ip;
    alert.dst_ip = dst_ip;
    alert.src_port = src_port;
    alert.dst_port = dst_port;
    alert.timestamp_us = timestamp_us;

    std::ostringstream ev;
    ev << "{\"base_domain\":\"" << json_escape(base) << "\""
       << ",\"qname\":\"" << json_escape(q->qname) << "\""
       << ",\"qtype\":" << q->qtype
       << ",\"entropy\":" << fmt_double(entropy, 3)
       << ",\"qname_len\":" << q->qname.size()
       << ",\"max_label_len\":" << max_lbl
       << ",\"window_queries\":" << total_q
       << ",\"unique_subdomains\":" << unique_subs.size()
       << ",\"txt_null_ratio\":" << fmt_double(txt_ratio, 3) << "}";
    alert.evidence_json = ev.str();
    return alert;
}

// ======================== ArpSpoofDetector ========================

ArpSpoofDetector::ArpSpoofDetector(ArpSpoofConfig config)
    : config_(config) {}

void ArpSpoofDetector::reset() noexcept {
    ip_to_mac_.clear();
    garp_windows_.clear();
}

std::optional<Alert> ArpSpoofDetector::inspect(const ArpInfo& arp, uint64_t timestamp_us) {
    if (arp.sender_mac.is_zero() || arp.sender_ip.to_v4_u32() == 0) {
        return std::nullopt;
    }

    const uint32_t ip_key = arp.sender_ip.to_v4_u32();
    const std::string ip_str = arp.sender_ip.to_string();
    const std::string new_mac_str = arp.sender_mac.to_string();

    // Check IP -> MAC conflict
    auto it = ip_to_mac_.find(ip_key);
    if (it == ip_to_mac_.end()) {
        if (ip_to_mac_.size() >= config_.max_arp_entries) {
            ip_to_mac_.erase(ip_to_mac_.begin());
        }
        ip_to_mac_.emplace(ip_key, ArpBinding{arp.sender_mac, timestamp_us, timestamp_us, 0, false});
    } else {
        ArpBinding& binding = it->second;
        binding.last_seen_us = timestamp_us;
        if (!(binding.mac == arp.sender_mac)) {
            const std::string old_mac_str = binding.mac.to_string();
            const bool cooled_down =
                !binding.conflict_alerted ||
                (timestamp_us >= binding.last_conflict_alert_us &&
                 (timestamp_us - binding.last_conflict_alert_us) >= config_.conflict_cooldown_us);

            binding.mac = arp.sender_mac;
            if (cooled_down) {
                binding.conflict_alerted = true;
                binding.last_conflict_alert_us = timestamp_us;

                Alert alert;
                alert.type = AlertType::ArpSpoofing;
                alert.severity = AlertSeverity::High;
                alert.score = arp.is_gratuitous() ? 92.0 : 85.0;
                alert.title = "ARP IP-MAC Conflict on " + ip_str;
                alert.reason = "MAC changed from " + old_mac_str + " to " + new_mac_str +
                               (arp.opcode == 2 ? " (ARP reply)" : " (ARP request)") +
                               (arp.is_gratuitous() ? " [gratuitous]" : "");
                alert.src_ip = ip_str;
                alert.dst_ip = arp.target_ip.to_string();
                alert.timestamp_us = timestamp_us;

                std::ostringstream ev;
                ev << "{\"ip\":\"" << ip_str << "\""
                   << ",\"old_mac\":\"" << old_mac_str << "\""
                   << ",\"new_mac\":\"" << new_mac_str << "\""
                   << ",\"opcode\":" << arp.opcode
                   << ",\"gratuitous\":" << (arp.is_gratuitous() ? "true" : "false") << "}";
                alert.evidence_json = ev.str();
                return alert;
            }
        }
    }

    // Check gratuitous ARP storm
    if (arp.is_gratuitous()) {
        if (garp_windows_.size() >= config_.max_arp_entries &&
            garp_windows_.find(ip_key) == garp_windows_.end()) {
            garp_windows_.erase(garp_windows_.begin());
        }
        GarpWindow& gw = garp_windows_[ip_key];
        while (!gw.timestamps_us.empty() &&
               timestamp_us > gw.timestamps_us.front() &&
               (timestamp_us - gw.timestamps_us.front()) > config_.garp_window_us) {
            gw.timestamps_us.pop_front();
        }
        gw.timestamps_us.push_back(timestamp_us);

        if (gw.timestamps_us.size() >= config_.garp_storm_threshold) {
            const bool cooled_down =
                !gw.alerted ||
                (timestamp_us >= gw.last_alert_us &&
                 (timestamp_us - gw.last_alert_us) >= config_.conflict_cooldown_us);
            if (cooled_down) {
                gw.alerted = true;
                gw.last_alert_us = timestamp_us;

                Alert alert;
                alert.type = AlertType::ArpSpoofing;
                alert.severity = AlertSeverity::Medium;
                alert.score = 70.0;
                alert.title = "Gratuitous ARP Storm from " + ip_str;
                alert.reason = std::to_string(gw.timestamps_us.size()) +
                               " gratuitous ARP packets within sliding window";
                alert.src_ip = ip_str;
                alert.dst_ip = arp.target_ip.to_string();
                alert.timestamp_us = timestamp_us;

                std::ostringstream ev;
                ev << "{\"ip\":\"" << ip_str << "\""
                   << ",\"mac\":\"" << new_mac_str << "\""
                   << ",\"gratuitous_count\":" << gw.timestamps_us.size()
                   << ",\"window_s\":" << (config_.garp_window_us / 1'000'000ULL) << "}";
                alert.evidence_json = ev.str();
                return alert;
            }
        }
    }

    return std::nullopt;
}

// ======================== C2BeaconDetector ========================

C2BeaconDetector::C2BeaconDetector(C2BeaconConfig config)
    : config_(config) {}

void C2BeaconDetector::reset() noexcept {
    last_alert_by_flow_.clear();
}

IatStats C2BeaconDetector::compute_iat_stats(const std::deque<uint64_t>& timestamps_us) noexcept {
    IatStats stats{};
    if (timestamps_us.size() < 2) {
        return stats;
    }

    const std::size_t n = timestamps_us.size() - 1;
    double sum = 0.0;
    std::size_t valid_count = 0;
    for (std::size_t i = 1; i < timestamps_us.size(); ++i) {
        if (timestamps_us[i] > timestamps_us[i - 1]) {
            sum += static_cast<double>(timestamps_us[i] - timestamps_us[i - 1]);
            ++valid_count;
        }
    }
    if (valid_count == 0) {
        return stats;
    }
    const double mean = sum / static_cast<double>(valid_count);
    if (mean <= 0.0) {
        return stats;
    }

    double sq_diff_sum = 0.0;
    for (std::size_t i = 1; i < timestamps_us.size(); ++i) {
        if (timestamps_us[i] > timestamps_us[i - 1]) {
            const double delta = static_cast<double>(timestamps_us[i] - timestamps_us[i - 1]) - mean;
            sq_diff_sum += delta * delta;
        }
    }
    const double variance = sq_diff_sum / static_cast<double>(valid_count);
    const double std_dev = std::sqrt(variance);

    stats.intervals = valid_count;
    stats.mean_us = mean;
    stats.std_dev_us = std_dev;
    stats.cv = std_dev / mean;
    (void)n;
    return stats;
}

std::optional<Alert> C2BeaconDetector::inspect(const FlowEntry& flow, uint64_t timestamp_us) {
    // Prefer outbound payload timestamps so TCP handshake RTTs do not distort beacon IAT CV.
    const auto& ts_series =
        !flow.beacon_timestamps_us.empty() ? flow.beacon_timestamps_us : flow.timestamps_us;
    if (ts_series.size() < config_.min_samples) {
        return std::nullopt;
    }
    // Focus on outbound traffic when initiator is private/internal and responder is external
    // (or still inspect symmetric lab captures if both are private on high ports? Allow non-DNS).
    if (flow.responder_port == 53) {
        return std::nullopt;
    }
    const bool outbound_like =
        (is_private_ipv4(flow.initiator_ip) && !is_private_ipv4(flow.responder_ip)) ||
        flow.responder_port == 443 || flow.responder_port == 80 || flow.responder_port == 8443;
    if (!outbound_like) {
        return std::nullopt;
    }

    const IatStats stats = compute_iat_stats(ts_series);
    if (stats.intervals + 1 < config_.min_samples) {
        return std::nullopt;
    }
    if (stats.mean_us < config_.min_mean_iat_us || stats.mean_us > config_.max_mean_iat_us) {
        return std::nullopt;
    }
    if (stats.cv > config_.max_cv) {
        return std::nullopt;
    }

    auto it = last_alert_by_flow_.find(flow.key);
    if (it != last_alert_by_flow_.end() &&
        timestamp_us >= it->second &&
        (timestamp_us - it->second) < config_.cooldown_us) {
        return std::nullopt;
    }
    if (last_alert_by_flow_.size() >= config_.max_tracked_flows &&
        it == last_alert_by_flow_.end()) {
        last_alert_by_flow_.erase(last_alert_by_flow_.begin());
    }
    last_alert_by_flow_[flow.key] = timestamp_us;

    const double mean_s = stats.mean_us / 1'000'000.0;
    const double std_s = stats.std_dev_us / 1'000'000.0;
    const double score = std::clamp(100.0 - (stats.cv / config_.max_cv) * 35.0, 65.0, 98.0);

    Alert alert;
    alert.type = AlertType::C2Beaconing;
    alert.severity = stats.cv < 0.10 ? AlertSeverity::Critical : AlertSeverity::High;
    alert.score = score;
    alert.title = "Periodic C2 Beacon to " + flow.responder_ip.to_string() +
                  ":" + std::to_string(flow.responder_port);
    alert.reason = "Consistent interval " + fmt_double(mean_s, 2) + "s (CV=" +
                   fmt_double(stats.cv, 3) + ", n=" + std::to_string(stats.intervals + 1) + ")";
    alert.src_ip = flow.initiator_ip.to_string();
    alert.dst_ip = flow.responder_ip.to_string();
    alert.src_port = flow.initiator_port;
    alert.dst_port = flow.responder_port;
    alert.timestamp_us = timestamp_us;

    std::ostringstream ev;
    ev << "{\"samples\":" << (stats.intervals + 1)
       << ",\"intervals\":" << stats.intervals
       << ",\"mean_iat_s\":" << fmt_double(mean_s, 3)
       << ",\"std_dev_s\":" << fmt_double(std_s, 3)
       << ",\"cv\":" << fmt_double(stats.cv, 4)
       << ",\"sni\":\"" << json_escape(flow.sni) << "\""
       << ",\"ja3\":\"" << json_escape(flow.ja3_hash) << "\""
       << ",\"ja4\":\"" << json_escape(flow.ja4) << "\"}";
    alert.evidence_json = ev.str();
    return alert;
}

}  // namespace dpi
