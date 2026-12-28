#pragma once

#include <cstdint>
#include <string>

namespace dpi {

enum class AlertType : uint8_t {
    DnsTunneling = 0,
    ArpSpoofing,
    C2Beaconing,
};

enum class AlertSeverity : uint8_t {
    Low = 0,
    Medium,
    High,
    Critical,
};

inline const char* alert_type_name(AlertType type) noexcept {
    switch (type) {
        case AlertType::DnsTunneling:
            return "DNS Tunneling";
        case AlertType::ArpSpoofing:
            return "ARP Spoofing";
        case AlertType::C2Beaconing:
            return "C2 Beaconing";
    }
    return "Unknown";
}

inline const char* alert_severity_name(AlertSeverity sev) noexcept {
    switch (sev) {
        case AlertSeverity::Low:
            return "low";
        case AlertSeverity::Medium:
            return "medium";
        case AlertSeverity::High:
            return "high";
        case AlertSeverity::Critical:
            return "critical";
    }
    return "low";
}

struct Alert {
    uint64_t id = 0;
    AlertType type = AlertType::DnsTunneling;
    AlertSeverity severity = AlertSeverity::Medium;
    double score = 0.0;  // 0.0 - 100.0 explainable risk score
    std::string title;
    std::string reason;
    std::string evidence_json;  // Compact JSON object with detector metrics
    std::string src_ip;
    std::string dst_ip;
    uint16_t src_port = 0;
    uint16_t dst_port = 0;
    uint64_t timestamp_us = 0;
    std::string slice_id;
};

}  // namespace dpi
