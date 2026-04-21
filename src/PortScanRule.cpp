#include "telemetry/PortScanRule.h"

#include <arpa/inet.h>
#include <cstring>
#include <sstream>

namespace ntg {

namespace {
std::string ipv4_to_string(std::uint32_t ip_host) {
    std::uint32_t be = htonl(ip_host);
    char buf[INET_ADDRSTRLEN];
    inet_ntop(AF_INET, &be, buf, sizeof(buf));
    return std::string(buf);
}
} // namespace

PortScanRule::PortScanRule(PortScanConfig cfg) : cfg_(cfg) {}

std::vector<Finding> PortScanRule::on_packet(const Packet& p, const FlowState&) {
    // Only TCP SYNs (connect attempts) count toward the scan window. UDP scans
    // exist but need a different detector with service-response correlation.
    if (p.proto != L4Proto::TCP) return {};
    if (!p.tcp_flags.syn || p.tcp_flags.ack) return {};

    std::lock_guard<std::mutex> lock(mu_);
    auto& w = per_source_[p.src_ip];

    w.events.emplace_back(p.ts, p.dst_port);
    w.port_refcount[p.dst_port] += 1;

    const auto cutoff = p.ts - std::chrono::seconds(cfg_.window_seconds);
    while (!w.events.empty() && w.events.front().first < cutoff) {
        auto [ts, port] = w.events.front();
        (void)ts;
        auto it = w.port_refcount.find(port);
        if (it != w.port_refcount.end() && --it->second == 0) {
            w.port_refcount.erase(it);
        }
        w.events.pop_front();
    }

    if (w.port_refcount.size() < cfg_.unique_dst_ports_threshold) return {};

    // Cooldown so a single ongoing scan does not emit hundreds of findings per
    // second; we re-alert only after the window has fully rolled.
    if (w.last_alert.time_since_epoch().count() != 0 &&
        p.ts - w.last_alert < std::chrono::seconds(cfg_.window_seconds)) {
        return {};
    }
    w.last_alert = p.ts;

    Finding f;
    f.rule_id     = id_;
    f.rule_name   = name_;
    f.severity    = Severity::High;
    f.observed_at = p.ts;
    f.subject     = ipv4_to_string(p.src_ip);
    std::ostringstream s;
    s << "Source " << f.subject << " contacted " << w.port_refcount.size()
      << " unique destination ports in the last " << cfg_.window_seconds << "s";
    f.summary = s.str();

    f.evidence["unique_ports"]       = w.port_refcount.size();
    f.evidence["window_seconds"]     = cfg_.window_seconds;
    f.evidence["threshold"]          = cfg_.unique_dst_ports_threshold;
    f.evidence["last_port"]          = p.dst_port;
    f.evidence["last_destination"]   = ipv4_to_string(p.dst_ip);
    return {f};
}

} // namespace ntg
