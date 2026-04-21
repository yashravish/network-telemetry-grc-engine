include(FetchContent)
FetchContent_Declare(
    googletest
    GIT_REPOSITORY https://github.com/google/googletest.git
    GIT_TAG v1.14.0)
set(gtest_force_shared_crt ON CACHE BOOL "" FORCE)
FetchContent_MakeAvailable(googletest)

set(NTG_TESTS
    test_bounded_queue.cpp
    test_packet_parser.cpp
    test_flow_table.cpp
    test_port_scan_rule.cpp
    test_traffic_spike_rule.cpp
    test_syn_dominance_rule.cpp
    test_compliance_mapper.cpp
    test_risk_register.cpp
    test_vendor_risk.cpp
    test_phishing_module.cpp
    test_report_generator.cpp)

add_executable(ntg_tests ${NTG_TESTS})
target_link_libraries(ntg_tests PRIVATE ntg_core GTest::gtest GTest::gtest_main)
target_include_directories(ntg_tests PRIVATE ${CMAKE_SOURCE_DIR}/include)

include(GoogleTest)
gtest_discover_tests(ntg_tests)
