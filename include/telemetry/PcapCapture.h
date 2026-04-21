// PcapCapture.h - libpcap-backed producer. Supports live capture and offline
// replay via the same interface so tests and benchmarks can feed canned traffic.
#pragma once

#include "telemetry/BoundedQueue.h"
#include "telemetry/Config.h"
#include "telemetry/Packet.h"
#include <atomic>
#include <cstdint>
#include <string>
#include <thread>

struct pcap; // forward-declare; we do not pull pcap.h into public headers
typedef struct pcap pcap_t;

namespace ntg {

struct CaptureStats {
    std::atomic<std::uint64_t> packets_captured{0};
    std::atomic<std::uint64_t> parse_failures{0};
    std::atomic<std::uint64_t> bytes_captured{0};
};

class PcapCapture {
public:
    PcapCapture(const CaptureConfig& cfg,
                BoundedQueue<Packet>& out,
                CaptureStats& stats);
    ~PcapCapture();

    PcapCapture(const PcapCapture&) = delete;
    PcapCapture& operator=(const PcapCapture&) = delete;

    // Opens the handle and spins a capture thread. Throws on open failure; the
    // operator should see the exact libpcap error rather than a silent idle.
    void start();

    // Stops the capture thread; safe to call more than once.
    void stop();

    bool running() const noexcept { return running_.load(); }

private:
    void run();

    CaptureConfig cfg_;
    BoundedQueue<Packet>& out_;
    CaptureStats& stats_;
    pcap_t* handle_ = nullptr;
    std::thread thread_;
    std::atomic<bool> running_{false};
};

} // namespace ntg
