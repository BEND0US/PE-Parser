// SPDX-License-Identifier: MIT
//
// Command-line front end, kept separate from main() so it can be unit tested.
#pragma once

#include <cstdint>
#include <iosfwd>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "peparser/report.hpp"

namespace peparser::cli {

enum ExitCode : int {
    kExitOk = 0,       ///< File analysed and recognised as PE.
    kExitUsage = 1,    ///< Invalid command line.
    kExitIoError = 2,  ///< Input could not be read or report could not be written.
    kExitNotPe = 3,    ///< File analysed but is not a (complete) PE image.
};

struct Options {
    std::string input;
    ReportFormat format = ReportFormat::Text;
    std::optional<std::string> output;
    bool extract_strings = false;
    std::size_t min_string_length = 5;
    std::size_t max_strings = 2000;
    double entropy_threshold = 7.2;
    std::uint64_t max_file_size_mib = 512;
    bool show_help = false;
    bool show_version = false;
};

struct ParsedArgs {
    std::optional<Options> options;  ///< Empty on error.
    std::string error;
};

[[nodiscard]] ParsedArgs parse_arguments(const std::vector<std::string_view>& args);

[[nodiscard]] std::string usage_text();

/// Runs the tool. `args` excludes the program name.
int run(const std::vector<std::string_view>& args, std::ostream& out, std::ostream& err);

}  // namespace peparser::cli
