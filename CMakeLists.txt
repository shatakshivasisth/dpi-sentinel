cmake_minimum_required(VERSION 3.16)

project(dpi_sentinel
    VERSION 0.4.0
    DESCRIPTION "Encrypted Traffic Anomaly & Deep Packet Inspection (DPI) Analyzer"
    LANGUAGES CXX
)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

option(DPI_BUILD_CAPTURE "Build libpcap capture wrapper and CLI engine" ON)
option(DPI_BUILD_SERVER "Build embedded cpp-httplib REST/SSE web server" ON)
option(DPI_BUILD_TESTS "Build C++ unit tests" ON)

# Strict warning flags interface library
add_library(dpi_warnings INTERFACE)
if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(dpi_warnings INTERFACE
        -Wall
        -Wextra
        -Wpedantic
        -Wshadow
        -Wconversion
        -Wsign-conversion
    )
elseif(MSVC)
    target_compile_options(dpi_warnings INTERFACE /W4)
endif()

find_package(Threads REQUIRED)
find_package(OpenSSL REQUIRED)

# Core header-only + L2-L4 parser library (no external dependencies)
add_library(dpi_core_parser STATIC
    engine/parser/packet_parser.cpp
)
target_include_directories(dpi_core_parser PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/engine
)
target_link_libraries(dpi_core_parser PUBLIC dpi_warnings)

# L7 parsers, TCP flow table, JA3/JA4 fingerprinting (OpenSSL EVP), signature DB
add_library(dpi_l7_flow STATIC
    engine/parser/dns_parser.cpp
    engine/parser/tls_parser.cpp
    engine/flow/flow_table.cpp
    engine/fingerprint/ja_fingerprint.cpp
    engine/fingerprint/signature_db.cpp
)
target_include_directories(dpi_l7_flow PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/engine
)
target_link_libraries(dpi_l7_flow PUBLIC
    dpi_core_parser
    OpenSSL::Crypto
    dpi_warnings
)

# Deterministic anomaly detectors
add_library(dpi_detector STATIC
    engine/detector/anomaly_detectors.cpp
)
target_include_directories(dpi_detector PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/engine
)
target_link_libraries(dpi_detector PUBLIC
    dpi_l7_flow
    dpi_warnings
)

if(DPI_BUILD_CAPTURE)
    find_path(PCAP_INCLUDE_DIR
        NAMES pcap/pcap.h pcap.h
    )
    find_library(PCAP_LIBRARY
        NAMES pcap
    )

    if(NOT PCAP_INCLUDE_DIR OR NOT PCAP_LIBRARY)
        message(FATAL_ERROR
            "libpcap development files not found (pcap.h / libpcap).\n"
            "Install them with: sudo apt install -y libpcap-dev libssl-dev pkg-config\n"
            "Or configure with -DDPI_BUILD_CAPTURE=OFF to build parser/ring-buffer tests only."
        )
    endif()

    add_library(dpi_capture STATIC
        engine/capture/pcap_capture.cpp
    )
    target_include_directories(dpi_capture PUBLIC
        ${CMAKE_CURRENT_SOURCE_DIR}/engine
        ${PCAP_INCLUDE_DIR}
    )
    target_link_libraries(dpi_capture PUBLIC
        dpi_core_parser
        ${PCAP_LIBRARY}
        Threads::Threads
        dpi_warnings
    )

    add_executable(dpi-sentinel-engine
        engine/main.cpp
    )
    target_link_libraries(dpi-sentinel-engine PRIVATE
        dpi_capture
        dpi_forensics
        dpi_detector
        dpi_l7_flow
        dpi_core_parser
        Threads::Threads
        dpi_warnings
    )

    add_library(dpi_forensics STATIC
        engine/forensics/pcap_slicer.cpp
    )
    target_include_directories(dpi_forensics PUBLIC
        ${CMAKE_CURRENT_SOURCE_DIR}/engine
        ${PCAP_INCLUDE_DIR}
    )
    target_link_libraries(dpi_forensics PUBLIC
        dpi_l7_flow
        ${PCAP_LIBRARY}
        Threads::Threads
        dpi_warnings
    )
endif()

if(DPI_BUILD_SERVER AND DPI_BUILD_CAPTURE)
    include(FetchContent)
    FetchContent_Declare(
        cpp_httplib
        GIT_REPOSITORY https://github.com/yhirose/cpp-httplib.git
        GIT_TAG        v0.18.3
        GIT_SHALLOW    TRUE
    )
    set(HTTPLIB_TEST OFF CACHE BOOL "" FORCE)
    set(HTTPLIB_INSTALL OFF CACHE BOOL "" FORCE)
    FetchContent_MakeAvailable(cpp_httplib)

    add_library(dpi_server_core STATIC
        server/engine_service.cpp
    )
    target_include_directories(dpi_server_core PUBLIC
        ${CMAKE_CURRENT_SOURCE_DIR}/server
        ${CMAKE_CURRENT_SOURCE_DIR}/engine
    )
    target_link_libraries(dpi_server_core PUBLIC
        dpi_capture
        dpi_forensics
        dpi_detector
        dpi_l7_flow
        dpi_core_parser
        Threads::Threads
        dpi_warnings
    )

    add_executable(dpi-sentinel-server
        server/main.cpp
    )
    target_include_directories(dpi-sentinel-server SYSTEM PRIVATE
        ${cpp_httplib_SOURCE_DIR}
    )
    target_include_directories(dpi-sentinel-server PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/server
        ${CMAKE_CURRENT_SOURCE_DIR}/engine
    )
    target_link_libraries(dpi-sentinel-server PRIVATE
        dpi_server_core
        Threads::Threads
        dpi_warnings
    )
endif()

if(DPI_BUILD_TESTS)
    enable_testing()

    add_executable(test_spsc_ring_buffer
        tests/test_spsc_ring_buffer.cpp
    )
    target_link_libraries(test_spsc_ring_buffer PRIVATE
        dpi_core_parser
        Threads::Threads
        dpi_warnings
    )
    add_test(NAME test_spsc_ring_buffer COMMAND test_spsc_ring_buffer)

    add_executable(test_packet_parser
        tests/test_packet_parser.cpp
    )
    target_link_libraries(test_packet_parser PRIVATE
        dpi_core_parser
        dpi_warnings
    )
    add_test(NAME test_packet_parser COMMAND test_packet_parser)

    add_executable(test_dns_parser
        tests/test_dns_parser.cpp
    )
    target_link_libraries(test_dns_parser PRIVATE
        dpi_l7_flow
        dpi_warnings
    )
    add_test(NAME test_dns_parser COMMAND test_dns_parser)

    add_executable(test_flow_table
        tests/test_flow_table.cpp
    )
    target_link_libraries(test_flow_table PRIVATE
        dpi_l7_flow
        dpi_warnings
    )
    add_test(NAME test_flow_table COMMAND test_flow_table)

    add_executable(test_tls_ja3_ja4
        tests/test_tls_ja3_ja4.cpp
    )
    target_link_libraries(test_tls_ja3_ja4 PRIVATE
        dpi_l7_flow
        dpi_warnings
    )
    add_test(NAME test_tls_ja3_ja4 COMMAND test_tls_ja3_ja4)

    add_executable(test_detectors
        tests/test_detectors.cpp
    )
    target_link_libraries(test_detectors PRIVATE
        dpi_detector
        dpi_warnings
    )
    add_test(NAME test_detectors COMMAND test_detectors)

    if(DPI_BUILD_CAPTURE)
        add_executable(test_pcap_slicer
            tests/test_pcap_slicer.cpp
        )
        target_link_libraries(test_pcap_slicer PRIVATE
            dpi_forensics
            ${PCAP_LIBRARY}
            dpi_warnings
        )
        add_test(NAME test_pcap_slicer COMMAND test_pcap_slicer)
    endif()
endif()
