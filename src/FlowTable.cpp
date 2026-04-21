#include "telemetry/FlowTable.h"

namespace ntg {

FlowTable::FlowTable(const FlowTableConfig& cfg) : cfg_(cfg) {
    flows_.reserve(cfg_.max_flows);
}

FlowState FlowTable::update(const Packet& p) {
    const FlowKey k = FlowKey::from(p);
    std::lock_guard<std::mutex> lock(mu_);

    if (flows_.size() >= cfg_.max_flows) {
        // Only evict when we are about to insert a new key. An existing key is
        // a free update.
        if (flows_.find(k) == flows_.end()) {
            evict_oldest_locked();
        }
    }

    auto& st = flows_[k];
    if (st.packets == 0) {
        st.first_seen = p.ts;
    }
    st.last_seen = p.ts;
    st.packets += 1;
    st.bytes += p.wire_bytes;

    if (p.proto == L4Proto::TCP) {
        if (p.tcp_flags.syn && !p.tcp_flags.ack) st.syn_count     += 1;
        if (p.tcp_flags.syn &&  p.tcp_flags.ack) st.syn_ack_count += 1;
        if (p.tcp_flags.ack && !p.tcp_flags.syn) st.ack_count     += 1;
        if (p.tcp_flags.fin) st.fin_count += 1;
        if (p.tcp_flags.rst) st.rst_count += 1;
    }
    return st;
}

std::size_t FlowTable::sweep(std::chrono::system_clock::time_point now) {
    std::lock_guard<std::mutex> lock(mu_);
    std::size_t removed = 0;
    const auto cutoff = now - std::chrono::seconds(cfg_.idle_expiry_seconds);
    for (auto it = flows_.begin(); it != flows_.end(); ) {
        if (it->second.last_seen < cutoff) {
            it = flows_.erase(it);
            ++removed;
        } else {
            ++it;
        }
    }
    return removed;
}

std::size_t FlowTable::size() const {
    std::lock_guard<std::mutex> lock(mu_);
    return flows_.size();
}

void FlowTable::evict_oldest_locked() {
    // O(N) eviction: acceptable because this only fires at the memory cap, which
    // a healthy deployment never reaches. If a misconfigured bound causes this
    // to hit in the hot path, the fix is to raise max_flows, not to add a heap.
    auto oldest = flows_.begin();
    if (oldest == flows_.end()) return;
    for (auto it = flows_.begin(); it != flows_.end(); ++it) {
        if (it->second.last_seen < oldest->second.last_seen) {
            oldest = it;
        }
    }
    flows_.erase(oldest);
}

} // namespace ntg
