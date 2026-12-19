// SPDX-License-Identifier: MIT
//
// libFuzzer entry point. Build with -DPEPARSER_BUILD_FUZZER=ON using Clang:
//
//   cmake -S . -B build-fuzz -DCMAKE_CXX_COMPILER=clang++ -DPEPARSER_BUILD_FUZZER=ON
//   cmake --build build-fuzz --target fuzz_parser
//   ./build-fuzz/tests/fuzz_parser -max_total_time=60 corpus/
//
// Seed the corpus with files from `generate_samples`.
#include <cstddef>
#include <cstdint>

#include "peparser/analysis.hpp"
#include "peparser/report.hpp"

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    peparser::AnalysisOptions options;
    options.extract_strings = true;
    options.reference_time = 1700000000;
    const auto report = peparser::analyze(peparser::Bytes(data, size), "fuzz", options);
    (void)peparser::render_text(report);
    (void)peparser::render_json(report);
    (void)peparser::render_markdown(report);
    return 0;
}
