#include "engine_service.hpp"
#include "json_util.hpp"

#include <httplib.h>

#include <atomic>
#include <chrono>
#include <csignal>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <sstream>
#include <string>
#include <thread>

namespace {

std::atomic<bool> g_shutdown{false};
httplib::Server* g_server_ptr = nullptr;

void on_signal(int) noexcept {
    g_shutdown.store(true, std::memory_order_relaxed);
    if (g_server_ptr != nullptr) {
        g_server_ptr->stop();
    }
}

std::string env_or(const char* name, const std::string& fallback) {
    const char* v = std::getenv(name);
    return (v != nullptr && *v != '\0') ? std::string(v) : fallback;
}

int env_int(const char* name, int fallback) {
    const char* v = std::getenv(name);
    if (v == nullptr || *v == '\0') return fallback;
    try {
        return std::stoi(v);
    } catch (...) {
        return fallback;
    }
}

std::size_t parse_query_size(const httplib::Request& req, const char* key, std::size_t fallback) {
    if (!req.has_param(key)) return fallback;
    try {
        const long long v = std::stoll(req.get_param_value(key));
        return v >= 0 ? static_cast<std::size_t>(v) : fallback;
    } catch (...) {
        return fallback;
    }
}

void set_security_headers(httplib::Response& res) {
    res.set_header("X-Content-Type-Options", "nosniff");
    res.set_header("X-Frame-Options", "DENY");
    res.set_header("Referrer-Policy", "strict-origin-when-cross-origin");
}

void set_json(httplib::Response& res, int status, const std::string& body) {
    res.status = status;
    set_security_headers(res);
    res.set_header("Cache-Control", "no-store");
    res.set_content(body, "application/json; charset=utf-8");
}

}  // namespace

int main() {
    dpi::ServerConfig cfg;
    cfg.bind_host = env_or("BIND_HOST", "127.0.0.1");
    cfg.bind_port = env_int("BIND_PORT", 8080);
    cfg.admin_token = env_or("ADMIN_TOKEN", "");
    cfg.initial_mode = env_or("ENGINE_MODE", "demo");
    cfg.demo_pcap_path = env_or("DEMO_PCAP_PATH", "data/samples/combined_demo.pcap");
    cfg.capture_interface = env_or("CAPTURE_INTERFACE", "eth0");
    cfg.ja3_db_path = env_or("JA3_DB_PATH", "data/ja3_signatures.json");
    cfg.web_dir = env_or("WEB_DIR", "web");
    cfg.upload_dir = env_or("UPLOAD_DIR", "uploads");
    cfg.slice_dir = env_or("SLICE_DIR", "slices");
    cfg.max_upload_bytes = static_cast<std::size_t>(env_int("MAX_UPLOAD_MB", 25)) * std::size_t{1024} * std::size_t{1024};
    cfg.max_storage_bytes = static_cast<uint64_t>(env_int("MAX_STORAGE_MB", 256)) * uint64_t{1024} * uint64_t{1024};
    cfg.slice_ttl_seconds = static_cast<uint64_t>(env_int("SLICE_TTL_MINUTES", 60)) * uint64_t{60};

    dpi::EngineService service(cfg);
    std::string start_err;
    if (!service.start(start_err)) {
        std::cerr << "Warning: failed to start initial mode '" << cfg.initial_mode
                  << "': " << start_err << "\n";
    }

    httplib::Server svr;
    svr.set_payload_max_length(cfg.max_upload_bytes + 1024ULL * 1024ULL);
    g_server_ptr = &svr;
    std::signal(SIGINT, on_signal);
    std::signal(SIGTERM, on_signal);

    // Health endpoint (for UptimeRobot / Better Stack / Docker healthcheck)
    svr.Get("/api/health", [&service](const httplib::Request&, httplib::Response& res) {
        set_json(res, 200, service.health_json());
    });

    // Summary stats & top JA3/JA4 fingerprints
    svr.Get("/api/stats", [&service](const httplib::Request&, httplib::Response& res) {
        set_json(res, 200, service.stats_json());
    });

    // Paginated, filterable flows
    svr.Get("/api/flows", [&service](const httplib::Request& req, httplib::Response& res) {
        const std::string q = req.has_param("q") ? req.get_param_value("q") : "";
        const std::string state = req.has_param("state") ? req.get_param_value("state") : "";
        const std::string proto = req.has_param("protocol") ? req.get_param_value("protocol") : "";
        const std::size_t limit = parse_query_size(req, "limit", 100);
        const std::size_t offset = parse_query_size(req, "offset", 0);
        set_json(res, 200, service.flows_json(q, state, proto, limit, offset));
    });

    // Filterable anomaly alerts
    svr.Get("/api/alerts", [&service](const httplib::Request& req, httplib::Response& res) {
        const std::string type = req.has_param("type") ? req.get_param_value("type") : "";
        const std::string sev = req.has_param("severity") ? req.get_param_value("severity") : "";
        const std::size_t limit = parse_query_size(req, "limit", 100);
        set_json(res, 200, service.alerts_json(type, sev, limit));
    });

    // Server-Sent Events (SSE) stream pushing telemetry ~1/sec and instant alerts
    svr.Get("/events", [&service](const httplib::Request&, httplib::Response& res) {
        set_security_headers(res);
        res.set_header("Cache-Control", "no-cache");
        res.set_header("Connection", "keep-alive");
        res.set_header("X-Accel-Buffering", "no");

        res.set_chunked_content_provider(
            "text/event-stream; charset=utf-8",
            [&service, last_alert = service.latest_alert_id(), last_tick = std::chrono::steady_clock::now()](
                std::size_t, httplib::DataSink& sink) mutable {
                if (g_shutdown.load(std::memory_order_relaxed)) {
                    sink.done();
                    return false;
                }

                // Instant alert push
                const auto fresh_alerts = service.alerts_since(last_alert);
                for (const auto& a : fresh_alerts) {
                    const std::string msg =
                        "event: alert\ndata: " + dpi::EngineService::alert_to_json(a) + "\n\n";
                    if (!sink.write(msg.data(), msg.size())) {
                        return false;
                    }
                    last_alert = a.id;
                }

                // Periodic ~1s telemetry push
                const auto now = std::chrono::steady_clock::now();
                if (std::chrono::duration_cast<std::chrono::milliseconds>(now - last_tick).count() >= 1000) {
                    const std::string payload =
                        "event: telemetry\ndata: " + service.telemetry_event_json() + "\n\n";
                    if (!sink.write(payload.data(), payload.size())) {
                        return false;
                    }
                    last_tick = now;
                }

                std::this_thread::sleep_for(std::chrono::milliseconds(150));
                return true;
            });
    });

    // PCAP / PCAPNG upload with strict size & magic-byte validation
    svr.Post("/api/upload", [&service, &cfg](const httplib::Request& req, httplib::Response& res) {
        if (!req.has_file("file")) {
            set_json(res, 400, "{\"error\":\"Missing multipart field 'file'\"}");
            return;
        }
        const auto file = req.get_file_value("file");
        if (file.content.empty()) {
            set_json(res, 400, "{\"error\":\"Uploaded file is empty\"}");
            return;
        }
        if (file.content.size() > cfg.max_upload_bytes) {
            set_json(res, 413, "{\"error\":\"File exceeds maximum allowed upload size\"}");
            return;
        }

        if (!dpi::EngineService::has_valid_pcap_magic(
                reinterpret_cast<const uint8_t*>(file.content.data()), file.content.size())) {
            set_json(res, 400,
                     "{\"error\":\"Invalid file magic bytes. Only .pcap and .pcapng files are accepted.\"}");
            return;
        }

        std::error_code ec;
        std::filesystem::create_directories(cfg.upload_dir, ec);
        const std::string safe_id = dpi::PcapSlicer::generate_uuid();
        const std::string ext =
            (file.content.size() >= 4 &&
             static_cast<uint8_t>(file.content[0]) == 0x0A &&
             static_cast<uint8_t>(file.content[1]) == 0x0D)
                ? ".pcapng"
                : ".pcap";
        const std::filesystem::path save_path =
            std::filesystem::path(cfg.upload_dir) / (safe_id + ext);

        {
            std::ofstream out(save_path, std::ios::binary | std::ios::trunc);
            if (!out.is_open()) {
                set_json(res, 500, "{\"error\":\"Failed to persist upload\"}");
                return;
            }
            out.write(file.content.data(), static_cast<std::streamsize>(file.content.size()));
        }

        const std::string safe_display =
            std::filesystem::path(file.filename.empty() ? ("upload" + ext) : file.filename)
                .filename()
                .string();
        const auto summary = service.analyze_uploaded_pcap(save_path, safe_display);

        // Remove raw uploaded file promptly after isolated analysis to protect disk.
        std::filesystem::remove(save_path, ec);

        if (!summary.ok) {
            set_json(res, 400, "{\"error\":" + dpi::json::quote(summary.error) + "}");
            return;
        }

        std::ostringstream os;
        os << "{\"status\":\"ok\""
           << ",\"filename\":" << dpi::json::quote(summary.filename)
           << ",\"total_packets\":" << summary.total_packets
           << ",\"parse_errors\":" << summary.parse_errors
           << ",\"tcp_packets\":" << summary.tcp_packets
           << ",\"udp_packets\":" << summary.udp_packets
           << ",\"arp_packets\":" << summary.arp_packets
           << ",\"dns_queries\":" << summary.dns_queries
           << ",\"tls_client_hellos\":" << summary.tls_client_hellos
           << ",\"flows_seen\":" << summary.flows_seen
           << ",\"alerts\":[";
        for (std::size_t i = 0; i < summary.alerts.size(); ++i) {
            if (i > 0) os << ",";
            os << dpi::EngineService::alert_to_json(summary.alerts[i]);
        }
        os << "]}";
        set_json(res, 200, os.str());
    });

    // Forensic PCAP slice download (strict UUID v4 check blocks path traversal)
    svr.Get(R"(/api/slices/([a-f0-9-]+))", [&service](const httplib::Request& req, httplib::Response& res) {
        const std::string slice_id = req.matches[1].str();
        if (!dpi::PcapSlicer::is_valid_uuid(slice_id)) {
            set_json(res, 400, "{\"error\":\"Invalid slice ID format\"}");
            return;
        }
        const auto path = service.resolve_slice(slice_id);
        if (path.empty()) {
            set_json(res, 404, "{\"error\":\"Slice not found or expired\"}");
            return;
        }
        std::ifstream in(path, std::ios::binary);
        if (!in.is_open()) {
            set_json(res, 404, "{\"error\":\"Slice unreadable\"}");
            return;
        }
        std::ostringstream buf;
        buf << in.rdbuf();
        set_security_headers(res);
        res.set_header("Content-Disposition",
                       "attachment; filename=\"dpi-slice-" + slice_id + ".pcap\"");
        res.set_content(buf.str(), "application/vnd.tcpdump.pcap");
    });

    // Mode switching (live mode requires X-Admin-Token matching ADMIN_TOKEN env var)
    svr.Post("/api/mode", [&service, &cfg](const httplib::Request& req, httplib::Response& res) {
        std::string mode = dpi::json::extract_string_field(req.body, "mode");
        std::string iface = dpi::json::extract_string_field(req.body, "interface");
        if (mode.empty()) {
            set_json(res, 400, "{\"error\":\"Missing 'mode' field\"}");
            return;
        }

        if (mode == "live") {
            if (cfg.admin_token.empty()) {
                set_json(res, 403,
                         "{\"error\":\"ADMIN_TOKEN is not configured; live mode is disabled.\"}");
                return;
            }
            const std::string provided = req.get_header_value("X-Admin-Token");
            if (provided.empty() || !dpi::EngineService::constant_time_equals(provided, cfg.admin_token)) {
                set_json(res, 401, "{\"error\":\"Invalid or missing X-Admin-Token\"}");
                return;
            }
        }

        std::string err;
        if (!service.switch_mode(mode, iface, err)) {
            set_json(res, 400, "{\"error\":" + dpi::json::quote(err) + "}");
            return;
        }
        set_json(res, 200,
                 "{\"status\":\"ok\",\"mode\":" + dpi::json::quote(mode) + "}");
    });

    // Static web dashboard serving
    if (!svr.set_mount_point("/", cfg.web_dir)) {
        std::cerr << "Warning: failed to mount static web directory '" << cfg.web_dir << "'\n";
    }

    std::cout << "dpi-sentinel server listening on http://" << cfg.bind_host << ":" << cfg.bind_port
              << " (mode=" << cfg.initial_mode << ", web_dir=" << cfg.web_dir << ")\n";
    svr.listen(cfg.bind_host, cfg.bind_port);

    service.stop();
    return 0;
}
