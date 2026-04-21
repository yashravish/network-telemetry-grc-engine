#include "telemetry/SynDominanceRule.h"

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

void drop_old(std::deque<std::chrono::system_clock::time_point>& dq,
              std::chrono::system_clock::time_point cutoff) {
    while (!dq.empty() && dq.front() < cutoff) dq.pop_front();
}
} // namespace

SynDominanceRule::SynDominanceRule(SynDominanceConfig cfg) : cfg_(cfg) {}

std::vector<Finding> SynDominanceRule::on_packet(const Packet& p, const FlowState&) {
    if (p.proto != L4Proto::TCP) return {};

    // We attribute:
    //   - SYN (no ACK) packets to the source IP of the packet.
    //   - SYN-ACK packets' ACKnowledgement to the destination IP of the packet,
    //     because that destination is the original SYN sender.
    const bool is_syn = p.tcp_flags.syn && !p.tcp_flags.ack;
    const bool is_syn_ack = p.tcp_flags.syn && p.tcp_flags.ack;
    if (!is_syn && !is_syn_ack) return {};

    std::uint32_t subject_ip = is_syn ? p.src_ip : p.dst_ip;

    std::lock_guard<std::mutex> lock(mu_);
    auto& sw = per_source_[subject_ip];

    if (is_syn)     sw.syns.push_back(p.ts);
    if (is_syn_ack) sw.syn_acks.push_back(p.ts);

    const auto cutoff = p.ts - std::chrono::seconds(cfg_.window_seconds);
    drop_old(sw.syns, cutoff);
    drop_old(sw.syn_acks, cutoff);

    if (sw.syns.size() < cfg_.min_syns) return {};

    const double total = static_cast<double>(sw.syns.size());
    const double acks  = static_cast<double>(sw.syn_acks.size());
    // Ratio of SYNs that did NOT get a SYN-ACK back in the same window.
    const double unack_ratio = (total - std::min(total, acks)) / total;

    if (unack_ratio < cfg_.ratio_threshold) return {};

    if (sw.last_alert.time_since_epoch().count() != 0 &&
        p.ts - sw.last_alert < std::chrono::seconds(cfg_.window_seconds)) {
        return {};
    }
    sw.last_alert = p.ts;

    Finding f;
    f.rule_id     = id_;
    f.rule_name   = name_;
    f.severity    = Severity::High;
    f.observed_at = p.ts;
    f.subject     = ipv4_to_string(subject_ip);
    std::ostringstream s;
    s << "Source " << f.subject << " emitted " << sw.syns.size()
      << " SYNs with only " << sw.syn_acks.size()
      << " SYN-ACKs in the last " << cfg_.window_seconds
      << "s (unack_ratio=" << unack_ratio << ")";
    f.summary = s.str();

    f.evidence["syn_count"]       = sw.syns.size();
    f.evidence["syn_ack_count"]   = sw.syn_acks.size();
    f.evidence["unack_ratio"]     = unack_ratio;
    f.evidence["ratio_threshold"] = cfg_.ratio_threshold;
    f.evidence["window_seconds"]  = cfg_.window_seconds;
    f.evidence["min_syns"]        = cfg_.min_syns;
    return {f};
}

} // namespace ntg
