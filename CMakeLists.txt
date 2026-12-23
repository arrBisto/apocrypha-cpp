cmake_minimum_required(VERSION 3.22)

project(apocrypha-cpp
    VERSION 1.0.0
    DESCRIPTION "Zero-Copy Virtual Context and Cognitive Paging Engine"
    LANGUAGES C CXX
)

# ------------------------------------------------------------------------------
# Build Options
# ------------------------------------------------------------------------------
if(ANDROID)
    set(APOCRYPHA_DEFAULT_DAEMON OFF)
else()
    set(APOCRYPHA_DEFAULT_DAEMON ON)
endif()

option(APOCRYPHA_BUILD_DAEMON "Build apocrypha-verifierd co-processor daemon" ${APOCRYPHA_DEFAULT_DAEMON})
option(APOCRYPHA_BUILD_TESTS "Build apocrypha_tests verification suite" ON)
option(APOCRYPHA_BUILD_EXAMPLES "Build integration example binaries" ON)
option(APOCRYPHA_BUILD_SHARED "Build libapocrypha as a shared library instead of static" OFF)
option(APOCRYPHA_ENABLE_NEON "Enable ARM64 NEON SIMD intrinsics when targeting arm64/aarch64" ON)

# ------------------------------------------------------------------------------
# Global C++20 / C11 Toolchain Rules (No Exceptions, No RTTI)
# ------------------------------------------------------------------------------
set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)

set(APOCRYPHA_COMMON_WARNINGS
    -Wall
    -Wextra
    -Wpedantic
    -Wconversion
    -Wsign-conversion
    -Wshadow
    -Wno-unused-parameter
)

set(APOCRYPHA_CXX_HARDENING
    -fno-exceptions
    -fno-rtti
)

if(CMAKE_BUILD_TYPE STREQUAL "Release" OR CMAKE_BUILD_TYPE STREQUAL "RelWithDebInfo")
    add_compile_options(-O3)
endif()

find_package(Threads REQUIRED)

# ------------------------------------------------------------------------------
# Target 1: libapocrypha (Zero Third-Party Dependencies)
# ------------------------------------------------------------------------------
set(APOCRYPHA_CORE_SOURCES
    src/storage/sparse_mmap_arena.cpp
    src/scanner/neon_simhash_scanner.cpp
    src/blueprint/blueprint_machine.cpp
    src/context/slot_composer.cpp
    src/ipc/verifier_socket_client.cpp
    src/apocrypha_c.cpp
)

if(APOCRYPHA_BUILD_SHARED)
    add_library(apocrypha SHARED ${APOCRYPHA_CORE_SOURCES})
    target_compile_definitions(apocrypha PUBLIC APOCRYPHA_SHARED_BUILD)
else()
    add_library(apocrypha STATIC ${APOCRYPHA_CORE_SOURCES})
endif()

add_library(apocrypha::apocrypha ALIAS apocrypha)

target_include_directories(apocrypha
    PUBLIC
        $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
        $<INSTALL_INTERFACE:include>
)

target_compile_features(apocrypha PUBLIC cxx_std_20)

target_compile_options(apocrypha
    PRIVATE
        ${APOCRYPHA_COMMON_WARNINGS}
        $<$<COMPILE_LANGUAGE:CXX>:${APOCRYPHA_CXX_HARDENING}>
)

if(APOCRYPHA_ENABLE_NEON AND (CMAKE_SYSTEM_PROCESSOR MATCHES "aarch64|arm64|ARM64"))
    target_compile_definitions(apocrypha PUBLIC APOCRYPHA_USE_NEON=1)
endif()

target_link_libraries(apocrypha
    PUBLIC
        Threads::Threads
)

if(ANDROID)
    target_link_libraries(apocrypha PUBLIC log)
endif()

set_target_properties(apocrypha PROPERTIES
    OUTPUT_NAME apocrypha
    POSITION_INDEPENDENT_CODE ON
    VERSION ${PROJECT_VERSION}
    SOVERSION 1
)

# ------------------------------------------------------------------------------
# Target 2: apocrypha-verifierd (Optional Kali proot / Linux Daemon)
# ------------------------------------------------------------------------------
if(APOCRYPHA_BUILD_DAEMON)
    find_package(PkgConfig REQUIRED)

    pkg_check_modules(UNICORN REQUIRED IMPORTED_TARGET unicorn)
    pkg_check_modules(CAPSTONE REQUIRED IMPORTED_TARGET capstone)

    pkg_check_modules(SYMENGINE QUIET IMPORTED_TARGET symengine)
    if(NOT SYMENGINE_FOUND)
        find_path(SYMENGINE_INCLUDE_DIR symengine/cwrapper.h
            PATH_SUFFIXES symengine
        )
        find_library(SYMENGINE_LIBRARY NAMES symengine)
        if(NOT SYMENGINE_INCLUDE_DIR OR NOT SYMENGINE_LIBRARY)
            message(FATAL_ERROR "libsymengine-dev not found. Run scripts/install_daemon_deps.sh or pass -DAPOCRYPHA_BUILD_DAEMON=OFF.")
        endif()
    endif()

    set(APOCRYPHA_DAEMON_SOURCES
        src/daemon/verifierd_main.cpp
    )

    add_executable(apocrypha-verifierd ${APOCRYPHA_DAEMON_SOURCES})

    target_include_directories(apocrypha-verifierd
        PRIVATE
            ${CMAKE_CURRENT_SOURCE_DIR}/include
    )

    target_compile_options(apocrypha-verifierd
        PRIVATE
            ${APOCRYPHA_COMMON_WARNINGS}
            $<$<COMPILE_LANGUAGE:CXX>:${APOCRYPHA_CXX_HARDENING}>
    )

    target_link_libraries(apocrypha-verifierd
        PRIVATE
            apocrypha
            PkgConfig::UNICORN
            PkgConfig::CAPSTONE
            Threads::Threads
    )

    if(SYMENGINE_FOUND)
        target_link_libraries(apocrypha-verifierd PRIVATE PkgConfig::SYMENGINE)
    else()
        target_include_directories(apocrypha-verifierd PRIVATE ${SYMENGINE_INCLUDE_DIR})
        target_link_libraries(apocrypha-verifierd PRIVATE ${SYMENGINE_LIBRARY})
    endif()
endif()

# ------------------------------------------------------------------------------
# Examples
# ------------------------------------------------------------------------------
if(APOCRYPHA_BUILD_EXAMPLES AND NOT ANDROID)
    add_executable(apocrypha_minimal_example examples/minimal_harness.cpp)
    target_link_libraries(apocrypha_minimal_example PRIVATE apocrypha)
    target_compile_options(apocrypha_minimal_example
        PRIVATE
            ${APOCRYPHA_COMMON_WARNINGS}
            $<$<COMPILE_LANGUAGE:CXX>:${APOCRYPHA_CXX_HARDENING}>
    )
endif()

# ------------------------------------------------------------------------------
# Tests
# ------------------------------------------------------------------------------
if(APOCRYPHA_BUILD_TESTS AND NOT ANDROID)
    enable_testing()

    add_executable(apocrypha_tests
        tests/test_apocrypha.cpp
    )

    target_include_directories(apocrypha_tests
        PRIVATE
            ${CMAKE_CURRENT_SOURCE_DIR}/include
    )

    target_link_libraries(apocrypha_tests
        PRIVATE
            apocrypha
            Threads::Threads
    )

    target_compile_options(apocrypha_tests
        PRIVATE
            ${APOCRYPHA_COMMON_WARNINGS}
            $<$<COMPILE_LANGUAGE:CXX>:${APOCRYPHA_CXX_HARDENING}>
    )

    if(APOCRYPHA_BUILD_DAEMON)
        target_compile_definitions(apocrypha_tests PRIVATE APOCRYPHA_HAS_VERIFIERD=1)
        target_compile_definitions(apocrypha_tests PRIVATE APOCRYPHA_VERIFIERD_PATH="$<TARGET_FILE:apocrypha-verifierd>")
    endif()

    add_test(NAME apocrypha_tests COMMAND apocrypha_tests)
endif()

# ------------------------------------------------------------------------------
# Installation Rules
# ------------------------------------------------------------------------------
include(GNUInstallDirs)

install(TARGETS apocrypha
    EXPORT apocryphaTargets
    ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR}
    LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR}
    RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR}
)

if(APOCRYPHA_BUILD_DAEMON)
    install(TARGETS apocrypha-verifierd
        RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR}
    )
endif()

install(DIRECTORY include/apocrypha
    DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}
)

install(EXPORT apocryphaTargets
    FILE apocryphaTargets.cmake
    NAMESPACE apocrypha::
    DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/apocrypha
)
