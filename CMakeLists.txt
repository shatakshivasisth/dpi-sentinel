cmake_minimum_required(VERSION 3.16)

project(dpi_sentinel
    VERSION 0.1.0
    DESCRIPTION "Encrypted Traffic Anomaly & Deep Packet Inspection (DPI) Analyzer"
    LANGUAGES CXX
)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

option(DPI_BUILD_CAPTURE "Build libpcap capture wrapper and CLI engine" ON)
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

# Core header-only + L2-L4 parser library (no external dependencies)
add_library(dpi_core_parser STATIC
    engine/parser/packet_parser.cpp
)
target_include_directories(dpi_core_parser PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/engine
)
target_link_libraries(dpi_core_parser PUBLIC dpi_warnings)

find_package(Threads REQUIRED)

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
        dpi_core_parser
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
endif()
