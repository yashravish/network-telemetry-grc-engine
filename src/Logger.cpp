#include "telemetry/Logger.h"

#include <atomic>
#include <chrono>
#include <ctime>
#include <iomanip>
#include <iostream>
#include <mutex>
#include <sstream>

namespace ntg::log {

namespace {
std::atomic<Level> g_level{Level::Info};
std::mutex g_io_mu;

const char* to_cstr(Level l) {
    switch (l) {
        case Level::Debug: return "DEBUG";
        case Level::Info:  return "INFO";
        case Level::Warn:  return "WARN";
        case Level::Error: return "ERROR";
    }
    return "?";
}

std::string timestamp() {
    using namespace std::chrono;
    auto now = system_clock::now();
    auto t = system_clock::to_time_t(now);
    auto us = duration_cast<microseconds>(now.time_since_epoch()) % 1'000'000;
    std::tm tm{};
#if defined(_WIN32)
    gmtime_s(&tm, &t);
#else
    gmtime_r(&t, &tm);
#endif
    std::ostringstream os;
    os << std::put_time(&tm, "%Y-%m-%dT%H:%M:%S") << '.'
       << std::setw(6) << std::setfill('0') << us.count() << 'Z';
    return os.str();
}
} // namespace

void set_level(Level lvl) { g_level.store(lvl); }

void write(Level lvl, std::string_view msg) {
    if (static_cast<int>(lvl) < static_cast<int>(g_level.load())) return;
    std::lock_guard<std::mutex> lock(g_io_mu);
    std::cerr << timestamp() << ' ' << to_cstr(lvl) << ' ' << msg << '\n';
}

} // namespace ntg::log
