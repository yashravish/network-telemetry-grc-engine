#include "telemetry/MetricsServer.h"

#include "telemetry/Logger.h"

#include <arpa/inet.h>
#include <cstring>
#include <fcntl.h>
#include <netinet/in.h>
#include <sstream>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>

#include <poll.h>

namespace ntg {

namespace {
bool set_reuseaddr(int fd) {
    int one = 1;
    return setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one)) == 0;
}
} // namespace

MetricsServer::MetricsServer(const MetricsConfig& cfg, Provider provider)
    : cfg_(cfg), provider_(std::move(provider)) {}

MetricsServer::~MetricsServer() { stop(); }

void MetricsServer::start() {
    if (!cfg_.enabled) return;
    listen_fd_ = ::socket(AF_INET, SOCK_STREAM, 0);
    if (listen_fd_ < 0) {
        log::error(std::string("metrics: socket: ") + std::strerror(errno));
        return;
    }
    set_reuseaddr(listen_fd_);

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port   = htons(cfg_.port);
    if (::inet_pton(AF_INET, cfg_.bind_address.c_str(), &addr.sin_addr) != 1) {
        log::error("metrics: invalid bind_address " + cfg_.bind_address);
        ::close(listen_fd_);
        listen_fd_ = -1;
        return;
    }
    if (::bind(listen_fd_, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) < 0) {
        log::error(std::string("metrics: bind: ") + std::strerror(errno));
        ::close(listen_fd_);
        listen_fd_ = -1;
        return;
    }
    if (::listen(listen_fd_, 16) < 0) {
        log::error(std::string("metrics: listen: ") + std::strerror(errno));
        ::close(listen_fd_);
        listen_fd_ = -1;
        return;
    }
    running_.store(true);
    thread_ = std::thread(&MetricsServer::run, this);
    log::info("metrics: listening on " + cfg_.bind_address + ":" + std::to_string(cfg_.port));
}

void MetricsServer::stop() {
    if (!running_.exchange(false)) return;
    if (listen_fd_ >= 0) {
        ::shutdown(listen_fd_, SHUT_RDWR);
        ::close(listen_fd_);
        listen_fd_ = -1;
    }
    if (thread_.joinable()) thread_.join();
}

void MetricsServer::run() {
    while (running_.load()) {
        pollfd pfd{listen_fd_, POLLIN, 0};
        int rc = ::poll(&pfd, 1, 500);
        if (rc <= 0) continue;

        int client = ::accept(listen_fd_, nullptr, nullptr);
        if (client < 0) continue;

        char buf[1024];
        ssize_t n = ::recv(client, buf, sizeof(buf) - 1, 0);
        if (n <= 0) { ::close(client); continue; }
        buf[n] = '\0';
        // We do not parse headers; any GET returns metrics, anything else 405.
        if (std::strncmp(buf, "GET ", 4) != 0) {
            const char* resp =
                "HTTP/1.0 405 Method Not Allowed\r\n"
                "Content-Length: 0\r\n\r\n";
            ::send(client, resp, std::strlen(resp), 0);
            ::close(client);
            continue;
        }
        std::string body = render(provider_());
        std::ostringstream hdr;
        hdr << "HTTP/1.0 200 OK\r\n"
            << "Content-Type: text/plain; version=0.0.4\r\n"
            << "Content-Length: " << body.size() << "\r\n"
            << "Connection: close\r\n\r\n";
        std::string head = hdr.str();
        ::send(client, head.data(), head.size(), 0);
        ::send(client, body.data(), body.size(), 0);
        ::close(client);
    }
}

std::string MetricsServer::render(const MetricsSnapshot& s) {
    std::ostringstream o;
    auto emit = [&](const char* name, const char* help, std::uint64_t v, const char* type = "counter") {
        o << "# HELP " << name << ' ' << help << '\n';
        o << "# TYPE " << name << ' ' << type << '\n';
        o << name << ' ' << v << '\n';
    };
    emit("ntg_packets_processed_total", "Packets parsed and dispatched to workers.",
         s.packets_processed);
    emit("ntg_parse_failures_total", "Captured packets that failed to parse.",
         s.parse_failures);
    emit("ntg_queue_depth", "Current bounded-queue depth.",
         s.queue_depth, "gauge");
    emit("ntg_queue_high_watermark", "Max bounded-queue depth observed since start.",
         s.queue_high_watermark, "gauge");
    emit("ntg_alerts_emitted_total", "Total alerts emitted by all rules.",
         s.alerts_emitted);
    emit("ntg_risks_generated_total", "Risk register entries (deduplicated).",
         s.risks_generated, "gauge");
    emit("ntg_flows_tracked", "Active flow-table entries.",
         s.flows_tracked, "gauge");
    emit("ntg_worker_packets_total", "Packets consumed by workers (sum over pool).",
         s.worker_packets_processed);
    return o.str();
}

} // namespace ntg
