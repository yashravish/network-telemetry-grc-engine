// Logger.h - minimal thread-safe logger. Deliberately not pulling in spdlog; our
// logging volume is low and stderr is adequate.
#pragma once

#include <mutex>
#include <string>
#include <string_view>

namespace ntg::log {

enum class Level { Debug, Info, Warn, Error };

void set_level(Level lvl);
void write(Level lvl, std::string_view msg);

inline void info(std::string_view m)  { write(Level::Info, m); }
inline void warn(std::string_view m)  { write(Level::Warn, m); }
inline void error(std::string_view m) { write(Level::Error, m); }
inline void debug(std::string_view m) { write(Level::Debug, m); }

} // namespace ntg::log
