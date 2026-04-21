// MetricsServer.h - tiny HTTP server exposing Prometheus-style text metrics.
//
// We hand-roll a single-threaded HTTP/1.0 responder rather than pull in a full
// HTTP library: the endpoint is GET-only, produces a few hundred bytes, and
// needs no parsers beyond "read request line, ignore headers, write response".
// Pulling cpp-httplib or Beast for this would be overkill.
#pragma once

#include "telemetry/Config.h"
#include <atomic>
#include <cstdint>
#include <functional>
#include <string>
#include <thread>

namespace ntg {

struct MetricsSnapshot {
    std::uint64_t packets_processed = 0;
    std::uint64_t parse_failures = 0;
    std::uint64_t queue_depth = 0;
    std::uint64_t queue_high_watermark = 0;
    std::uint64_t alerts_emitted = 0;
    std::uint64_t risks_generated = 0;
    std::uint64_t flows_tracked = 0;
    std::uint64_t worker_packets_processed = 0;
};

class MetricsServer {
public:
    using Provider = std::function<MetricsSnapshot()>;

    MetricsServer(const MetricsConfig& cfg, Provider provider);
    ~MetricsServer();

    MetricsServer(const MetricsServer&) = delete;
    MetricsServer& operator=(const MetricsServer&) = delete;

    void start();
    void stop();

private:
    void run();
    static std::string render(const MetricsSnapshot& s);

    MetricsConfig cfg_;
    Provider provider_;
    std::thread thread_;
    std::atomic<bool> running_{false};
    int listen_fd_ = -1;
};

} // namespace ntg
