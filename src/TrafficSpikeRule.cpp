#include "telemetry/TrafficSpikeRule.h"

#include <arpa/inet.h>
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

TrafficSpikeRule::TrafficSpikeRule(TrafficSpikeConfig cfg) : cfg_(cfg) {}

std::vector<Finding> TrafficSpikeRule::on_packet(const Packet& p, const FlowState&) {
    std::lock_guard<std::mutex> lock(mu_);
    auto& st = per_dst_[p.dst_ip];

    if (st.bucket_start.time_since_epoch().count() == 0) {
        st.bucket_start = p.ts;
    }

    const auto bucket_len = std::chrono::seconds(cfg_.window_seconds);
    if (p.ts - st.bucket_start >= bucket_len) {
        const double observed_pps =
            static_cast<double>(st.bucket_packets) / static_cast<double>(cfg_.window_seconds);

        std::vector<Finding> out;
        if (st.warm && st.ewma_pps >= cfg_.min_baseline_pps &&
            observed_pps > cfg_.k * st.ewma_pps &&
            (st.last_alert.time_since_epoch().count() == 0 ||
             p.ts - st.last_alert >= bucket_len)) {
            Finding f;
            f.rule_id     = id_;
            f.rule_name   = name_;
            f.severity    = Severity::Medium;
            f.observed_at = p.ts;
            f.subject     = ipv4_to_string(p.dst_ip);
            std::ostringstream s;
            s << "Destination " << f.subject << " saw " << observed_pps
              << " pps vs baseline " << st.ewma_pps << " pps (k=" << cfg_.k << ")";
            f.summary = s.str();

            f.evidence["observed_pps"]     = observed_pps;
            f.evidence["baseline_pps"]     = st.ewma_pps;
            f.evidence["k"]                = cfg_.k;
            f.evidence["window_seconds"]   = cfg_.window_seconds;
            f.evidence["min_baseline_pps"] = cfg_.min_baseline_pps;
            out.push_back(std::move(f));
            st.last_alert = p.ts;
        }

        // Advance EWMA and roll the bucket. We use exponential smoothing over
        // discrete buckets rather than a sliding window for O(1) update cost.
        if (!st.warm) {
            st.ewma_pps = observed_pps;
            st.warm = true;
        } else {
            st.ewma_pps = cfg_.ewma_alpha * observed_pps +
                          (1.0 - cfg_.ewma_alpha) * st.ewma_pps;
        }
        st.bucket_start   = p.ts;
        st.bucket_packets = 0;
        if (!out.empty()) return out;
    }

    st.bucket_packets += 1;
    return {};
}

} // namespace ntg
