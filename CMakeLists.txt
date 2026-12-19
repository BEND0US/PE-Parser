cmake_minimum_required(VERSION 3.20)

project(peparser
    VERSION 1.0.0
    DESCRIPTION "Static analysis tool for Windows Portable Executable files"
    LANGUAGES CXX)

option(PEPARSER_BUILD_TESTS "Build unit tests" ${PROJECT_IS_TOP_LEVEL})
option(PEPARSER_BUILD_EXAMPLES "Build the synthetic sample generator" ${PROJECT_IS_TOP_LEVEL})
option(PEPARSER_ENABLE_SANITIZERS "Build with AddressSanitizer and UndefinedBehaviorSanitizer" OFF)
option(PEPARSER_WARNINGS_AS_ERRORS "Treat compiler warnings as errors" OFF)
option(PEPARSER_BUILD_FUZZER "Build the libFuzzer harness (Clang only)" OFF)

if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
    set(CMAKE_BUILD_TYPE Release CACHE STRING "Build type" FORCE)
endif()

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

list(APPEND CMAKE_MODULE_PATH "${CMAKE_CURRENT_SOURCE_DIR}/cmake")
include(ProjectOptions)

configure_file(include/peparser/version.hpp.in
               "${CMAKE_CURRENT_BINARY_DIR}/generated/peparser/version.hpp" @ONLY)

# --- Core library ---------------------------------------------------------------
add_library(peparser_core STATIC
    src/analysis.cpp
    src/entropy.cpp
    src/file_io.cpp
    src/hash.cpp
    src/json_writer.cpp
    src/pe_parser.cpp
    src/pe_types.cpp
    src/report_common.cpp
    src/report_json.cpp
    src/report_markdown.cpp
    src/report_text.cpp
    src/strings.cpp
    src/text.cpp)
add_library(peparser::core ALIAS peparser_core)
target_include_directories(peparser_core
    PUBLIC
        "${CMAKE_CURRENT_SOURCE_DIR}/include"
        "${CMAKE_CURRENT_BINARY_DIR}/generated")
target_compile_features(peparser_core PUBLIC cxx_std_20)
peparser_configure_target(peparser_core)

# --- Command-line front end -----------------------------------------------------
add_library(peparser_cli STATIC src/cli/cli.cpp)
target_include_directories(peparser_cli PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}/src/cli")
target_link_libraries(peparser_cli PUBLIC peparser_core)
peparser_configure_target(peparser_cli)

add_executable(peparser src/cli/main.cpp)
target_link_libraries(peparser PRIVATE peparser_cli)
peparser_configure_target(peparser)

include(GNUInstallDirs)
install(TARGETS peparser RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})

# --- Tests, examples, fuzzing ------------------------------------------------------
if(PEPARSER_BUILD_TESTS OR PEPARSER_BUILD_EXAMPLES OR PEPARSER_BUILD_FUZZER)
    # Synthetic PE builder shared by tests, examples and the fuzzer.
    add_library(peparser_testsupport STATIC tests/support/pe_builder.cpp)
    target_include_directories(peparser_testsupport PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}/tests/support")
    target_link_libraries(peparser_testsupport PUBLIC peparser_core)
    peparser_configure_target(peparser_testsupport)
endif()

if(PEPARSER_BUILD_EXAMPLES)
    add_subdirectory(examples)
endif()

if(PEPARSER_BUILD_TESTS)
    enable_testing()
    add_subdirectory(tests)
endif()
