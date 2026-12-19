add_executable(peparser_tests
    test_main.cpp
    test_primitives.cpp
    test_parser.cpp
    test_malformed.cpp
    test_analysis.cpp
    test_report.cpp
    test_cli.cpp)
target_link_libraries(peparser_tests PRIVATE peparser_cli peparser_testsupport)
peparser_configure_target(peparser_tests)

add_test(NAME unit COMMAND peparser_tests)

# End-to-end tests of the installed binary against generated samples.
if(PEPARSER_BUILD_EXAMPLES)
    set(sample_dir "${CMAKE_CURRENT_BINARY_DIR}/samples")
    add_test(NAME e2e.generate_samples COMMAND generate_samples "${sample_dir}")
    set_tests_properties(e2e.generate_samples PROPERTIES FIXTURES_SETUP samples)

    add_test(NAME e2e.text COMMAND peparser "${sample_dir}/hello_pe64.exe")
    add_test(NAME e2e.json COMMAND peparser -f json "${sample_dir}/hello_pe32.exe")
    add_test(NAME e2e.markdown COMMAND peparser -f markdown -s "${sample_dir}/sample_dll64.dll")
    add_test(NAME e2e.indicators COMMAND peparser "${sample_dir}/indicators_demo.exe")
    set_tests_properties(e2e.text e2e.json e2e.markdown e2e.indicators PROPERTIES FIXTURES_REQUIRED samples)
    set_tests_properties(e2e.indicators PROPERTIES PASS_REGULAR_EXPRESSION "SECTION_HIGH_ENTROPY")

    add_test(NAME e2e.not_pe COMMAND peparser "${CMAKE_CURRENT_SOURCE_DIR}/CMakeLists.txt")
    set_tests_properties(e2e.not_pe PROPERTIES WILL_FAIL TRUE)
    add_test(NAME e2e.usage_error COMMAND peparser)
    set_tests_properties(e2e.usage_error PROPERTIES WILL_FAIL TRUE)
endif()

if(PEPARSER_BUILD_FUZZER)
    if(NOT CMAKE_CXX_COMPILER_ID MATCHES "Clang")
        message(FATAL_ERROR "PEPARSER_BUILD_FUZZER requires Clang (libFuzzer)")
    endif()
    add_executable(fuzz_parser fuzz_parser.cpp)
    target_link_libraries(fuzz_parser PRIVATE peparser_core)
    target_compile_options(fuzz_parser PRIVATE -fsanitize=fuzzer,address,undefined)
    target_link_options(fuzz_parser PRIVATE -fsanitize=fuzzer,address,undefined)
endif()
