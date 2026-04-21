cmake_minimum_required(VERSION 3.20)
project(network_telemetry_grc
    VERSION 0.1.0
    DESCRIPTION "High-Performance Network Telemetry & GRC Risk Engine"
    LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

if(NOT CMAKE_BUILD_TYPE)
    set(CMAKE_BUILD_TYPE Release CACHE STRING "Build type" FORCE)
endif()

add_compile_options(-Wall -Wextra -Wpedantic -Wshadow -Wconversion -Wsign-conversion)

option(NTG_BUILD_TESTS "Build unit tests" ON)
option(NTG_ENABLE_ASAN "Enable AddressSanitizer in Debug" OFF)

if(NTG_ENABLE_ASAN AND CMAKE_BUILD_TYPE STREQUAL "Debug")
    add_compile_options(-fsanitize=address -fno-omit-frame-pointer)
    add_link_options(-fsanitize=address)
endif()

include(FetchContent)

# nlohmann/json (single-header, justified: config + alert/report serialization
# benefit strongly from a proper JSON library; rolling our own would be error-prone).
FetchContent_Declare(
    json
    GIT_REPOSITORY https://github.com/nlohmann/json.git
    GIT_TAG v3.11.3)
set(JSON_BuildTests OFF CACHE INTERNAL "")
FetchContent_MakeAvailable(json)

# libpcap is resolved via the system package manager (libpcap-dev).
find_path(PCAP_INCLUDE_DIR pcap.h REQUIRED)
find_library(PCAP_LIBRARY NAMES pcap REQUIRED)
message(STATUS "libpcap: ${PCAP_LIBRARY}")

find_package(Threads REQUIRED)

set(NTG_CORE_SOURCES
    src/Config.cpp
    src/PacketParser.cpp
    src/PcapCapture.cpp
    src/FlowTable.cpp
    src/PortScanRule.cpp
    src/TrafficSpikeRule.cpp
    src/SynDominanceRule.cpp
    src/ComplianceMapper.cpp
    src/RiskRegisterEngine.cpp
    src/VendorRiskEngine.cpp
    src/ReportGenerator.cpp
    src/PhishingModule.cpp
    src/MetricsServer.cpp
    src/Logger.cpp)

add_library(ntg_core STATIC ${NTG_CORE_SOURCES})
target_include_directories(ntg_core
    PUBLIC
        ${CMAKE_CURRENT_SOURCE_DIR}/include
    PRIVATE
        ${PCAP_INCLUDE_DIR})
target_link_libraries(ntg_core
    PUBLIC
        nlohmann_json::nlohmann_json
        Threads::Threads
    PRIVATE
        ${PCAP_LIBRARY})

add_executable(ntg_engine src/main.cpp)
target_link_libraries(ntg_engine PRIVATE ntg_core)

install(TARGETS ntg_engine RUNTIME DESTINATION bin)
install(DIRECTORY configs/ DESTINATION share/ntg/configs)

if(NTG_BUILD_TESTS)
    enable_testing()
    add_subdirectory(tests)
endif()
