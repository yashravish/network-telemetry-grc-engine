#include "telemetry/PcapCapture.h"

#include "telemetry/Logger.h"
#include "telemetry/PacketParser.h"

#include <pcap.h>

#include <chrono>
#include <cstring>
#include <stdexcept>

namespace ntg {

namespace {

struct CaptureCtx {
    BoundedQueue<Packet>* queue;
    CaptureStats* stats;
    std::atomic<bool>* running;
};

void on_packet(u_char* user, const struct pcap_pkthdr* h, const u_char* bytes) {
    auto* ctx = reinterpret_cast<CaptureCtx*>(user);
    if (!ctx->running->load(std::memory_order_relaxed)) return;

    auto secs  = std::chrono::seconds(h->ts.tv_sec);
    auto usecs = std::chrono::microseconds(h->ts.tv_usec);
    auto ts    = std::chrono::system_clock::time_point(secs + usecs);

    auto parsed = PacketParser::parse_ethernet(
        bytes, h->caplen, h->len, ts);

    ctx->stats->packets_captured.fetch_add(1, std::memory_order_relaxed);
    ctx->stats->bytes_captured.fetch_add(h->len, std::memory_order_relaxed);

    if (!parsed) {
        ctx->stats->parse_failures.fetch_add(1, std::memory_order_relaxed);
        return;
    }
    // Block-on-full backpressure: if the worker pool is behind, the capture
    // thread stalls here. We prefer this over silently dropping; drops mean
    // missed attacks. Operators observe stall via queue_high_watermark metric.
    ctx->queue->push(std::move(*parsed));
}

} // namespace

PcapCapture::PcapCapture(const CaptureConfig& cfg,
                         BoundedQueue<Packet>& out,
                         CaptureStats& stats)
    : cfg_(cfg), out_(out), stats_(stats) {}

PcapCapture::~PcapCapture() { stop(); }

void PcapCapture::start() {
    char errbuf[PCAP_ERRBUF_SIZE];
    errbuf[0] = '\0';

    if (!cfg_.pcap_file.empty()) {
        handle_ = pcap_open_offline(cfg_.pcap_file.c_str(), errbuf);
        if (!handle_) {
            throw std::runtime_error(std::string("pcap_open_offline: ") + errbuf);
        }
        log::info("capture: offline file " + cfg_.pcap_file);
    } else {
        handle_ = pcap_create(cfg_.interface.c_str(), errbuf);
        if (!handle_) {
            throw std::runtime_error(std::string("pcap_create: ") + errbuf);
        }
        pcap_set_snaplen(handle_, cfg_.snaplen);
        pcap_set_promisc(handle_, cfg_.promiscuous ? 1 : 0);
        pcap_set_timeout(handle_, cfg_.timeout_ms);
        pcap_set_immediate_mode(handle_, 1);
        int rc = pcap_activate(handle_);
        if (rc < 0) {
            std::string msg = pcap_geterr(handle_);
            pcap_close(handle_);
            handle_ = nullptr;
            throw std::runtime_error("pcap_activate: " + msg);
        }
        if (rc > 0) {
            log::warn(std::string("pcap_activate warning: ") + pcap_statustostr(rc));
        }
        log::info("capture: live interface " + cfg_.interface);
    }

    if (!cfg_.bpf_filter.empty()) {
        bpf_program prog{};
        if (pcap_compile(handle_, &prog, cfg_.bpf_filter.c_str(), 1, PCAP_NETMASK_UNKNOWN) < 0) {
            std::string msg = pcap_geterr(handle_);
            pcap_close(handle_);
            handle_ = nullptr;
            throw std::runtime_error("pcap_compile: " + msg);
        }
        if (pcap_setfilter(handle_, &prog) < 0) {
            std::string msg = pcap_geterr(handle_);
            pcap_freecode(&prog);
            pcap_close(handle_);
            handle_ = nullptr;
            throw std::runtime_error("pcap_setfilter: " + msg);
        }
        pcap_freecode(&prog);
    }

    int dlt = pcap_datalink(handle_);
    if (dlt != DLT_EN10MB) {
        // We only know how to strip Ethernet in this build; fail loudly.
        std::string msg = "unsupported datalink type: ";
        msg += std::to_string(dlt);
        pcap_close(handle_);
        handle_ = nullptr;
        throw std::runtime_error(msg);
    }

    running_.store(true);
    thread_ = std::thread(&PcapCapture::run, this);
}

void PcapCapture::stop() {
    if (!running_.exchange(false)) return;
    if (handle_) pcap_breakloop(handle_);
    if (thread_.joinable()) thread_.join();
    if (handle_) {
        pcap_close(handle_);
        handle_ = nullptr;
    }
}

void PcapCapture::run() {
    CaptureCtx ctx{&out_, &stats_, &running_};
    // pcap_loop returns when pcap_breakloop is called or at EOF (offline).
    int rc = pcap_loop(handle_, -1, &on_packet, reinterpret_cast<u_char*>(&ctx));
    if (rc == -1) {
        log::error(std::string("pcap_loop failed: ") + pcap_geterr(handle_));
    } else if (rc == -2) {
        log::info("capture: breakloop received");
    } else {
        log::info("capture: reached end of pcap");
    }
    running_.store(false);
    out_.close();
}

} // namespace ntg
