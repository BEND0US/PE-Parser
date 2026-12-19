// SPDX-License-Identifier: MIT
#include "cli.hpp"

#include <charconv>
#include <cstdlib>
#include <filesystem>
#include <ostream>
#include <system_error>

#include "peparser/analysis.hpp"
#include "peparser/file_io.hpp"
#include "peparser/version.hpp"

namespace peparser::cli {
namespace {

template <typename T>
bool parse_unsigned(std::string_view text, T& out, T min, T max) {
    T value{};
    const auto* end = text.data() + text.size();
    const auto [ptr, ec] = std::from_chars(text.data(), end, value);
    if (ec != std::errc{} || ptr != end || value < min || value > max) {
        return false;
    }
    out = value;
    return true;
}

bool parse_double(std::string_view text, double& out, double min, double max) {
    const std::string copy(text);
    char* end = nullptr;
    const double value = std::strtod(copy.c_str(), &end);
    if (copy.empty() || end != copy.c_str() + copy.size() || !(value >= min && value <= max)) {
        return false;
    }
    out = value;
    return true;
}

}  // namespace

std::string usage_text() {
    return std::string("PE Parser ") + kVersionString +
           " - static analysis of Windows Portable Executable files\n"
           "\n"
           "Usage: peparser [options] <file>\n"
           "\n"
           "The input file is only read; it is never executed or modified.\n"
           "\n"
           "Options:\n"
           "  -f, --format <fmt>          Report format: text (default), json, markdown\n"
           "  -o, --output <path>         Write the report to <path> instead of stdout\n"
           "  -s, --strings               Include ASCII and UTF-16LE strings in the report\n"
           "      --min-string-length <n> Minimum string length (default 5, range 2-256)\n"
           "      --max-strings <n>       Maximum number of strings (default 2000)\n"
           "      --entropy-threshold <x> High-entropy threshold in bits/byte (default 7.2)\n"
           "      --max-file-size <MiB>   Refuse larger input files (default 512)\n"
           "  -h, --help                  Show this help\n"
           "  -V, --version               Show version\n"
           "\n"
           "Exit status: 0 PE analysed, 1 usage error, 2 I/O error, 3 not a valid PE file.\n";
}

ParsedArgs parse_arguments(const std::vector<std::string_view>& args) {
    Options opt;
    ParsedArgs result;
    auto fail = [&](std::string message) {
        result.options.reset();
        result.error = std::move(message);
        return result;
    };

    for (std::size_t i = 0; i < args.size(); ++i) {
        std::string_view arg = args[i];
        std::string_view inline_value;
        bool has_inline = false;
        if (arg.rfind("--", 0) == 0) {
            if (const auto eq = arg.find('='); eq != std::string_view::npos) {
                inline_value = arg.substr(eq + 1);
                arg = arg.substr(0, eq);
                has_inline = true;
            }
        }
        auto next_value = [&](std::string_view& value) -> bool {
            if (has_inline) {
                value = inline_value;
                return true;
            }
            if (i + 1 >= args.size()) {
                return false;
            }
            value = args[++i];
            return true;
        };
        std::string_view value;

        if (arg == "-h" || arg == "--help") {
            opt.show_help = true;
        } else if (arg == "-V" || arg == "--version") {
            opt.show_version = true;
        } else if (arg == "-s" || arg == "--strings") {
            opt.extract_strings = true;
        } else if (arg == "-f" || arg == "--format") {
            if (!next_value(value))
                return fail("missing value for " + std::string(arg));
            const auto format = parse_report_format(value);
            if (!format)
                return fail("unknown format '" + std::string(value) + "' (expected text, json or markdown)");
            opt.format = *format;
        } else if (arg == "-o" || arg == "--output") {
            if (!next_value(value) || value.empty())
                return fail("missing value for " + std::string(arg));
            opt.output = std::string(value);
        } else if (arg == "--min-string-length") {
            if (!next_value(value) || !parse_unsigned<std::size_t>(value, opt.min_string_length, 2, 256))
                return fail("--min-string-length expects an integer between 2 and 256");
        } else if (arg == "--max-strings") {
            if (!next_value(value) || !parse_unsigned<std::size_t>(value, opt.max_strings, 1, 1000000))
                return fail("--max-strings expects an integer between 1 and 1000000");
        } else if (arg == "--entropy-threshold") {
            if (!next_value(value) || !parse_double(value, opt.entropy_threshold, 0.0, 8.0))
                return fail("--entropy-threshold expects a number between 0 and 8");
        } else if (arg == "--max-file-size") {
            if (!next_value(value) || !parse_unsigned<std::uint64_t>(value, opt.max_file_size_mib, 1, 4096))
                return fail("--max-file-size expects a size in MiB between 1 and 4096");
        } else if (arg == "--") {
            for (++i; i < args.size(); ++i) {
                if (!opt.input.empty())
                    return fail("only one input file may be given");
                opt.input = std::string(args[i]);
            }
        } else if (arg.size() > 1 && arg[0] == '-') {
            return fail("unknown option '" + std::string(arg) + "'");
        } else {
            if (has_inline)
                return fail("unexpected value in '" + std::string(args[i]) + "'");
            if (!opt.input.empty())
                return fail("only one input file may be given");
            opt.input = std::string(arg);
        }
        if (has_inline && (arg == "-h" || arg == "--help" || arg == "--version" || arg == "--strings")) {
            return fail("option " + std::string(arg) + " does not take a value");
        }
    }
    if (opt.input.empty() && !opt.show_help && !opt.show_version) {
        return fail("no input file given");
    }
    result.options = opt;
    return result;
}

int run(const std::vector<std::string_view>& args, std::ostream& out, std::ostream& err) {
    const auto parsed = parse_arguments(args);
    if (!parsed.options) {
        err << "peparser: " << parsed.error << "\n\n" << usage_text();
        return kExitUsage;
    }
    const Options& opt = *parsed.options;
    if (opt.show_help) {
        out << usage_text();
        return kExitOk;
    }
    if (opt.show_version) {
        out << "peparser " << kVersionString << '\n';
        return kExitOk;
    }

    const std::filesystem::path input(opt.input);
    if (opt.output) {
        std::error_code ec;
        if (std::filesystem::equivalent(input, std::filesystem::path(*opt.output), ec) && !ec) {
            err << "peparser: refusing to overwrite the input file with the report\n";
            return kExitUsage;
        }
    }

    std::vector<std::uint8_t> data;
    try {
        data = read_file(input, opt.max_file_size_mib * 1024 * 1024);
    } catch (const FileError& e) {
        err << "peparser: " << e.what() << '\n';
        return kExitIoError;
    }

    AnalysisOptions aopt;
    aopt.high_entropy_threshold = opt.entropy_threshold;
    aopt.extract_strings = opt.extract_strings;
    aopt.strings.min_length = opt.min_string_length;
    aopt.strings.max_count = opt.max_strings;

    const auto report = analyze(data, path_to_utf8(input.filename()), aopt);
    const std::string text = render(report, opt.format);

    if (opt.output) {
        try {
            write_text_file(*opt.output, text);
        } catch (const FileError& e) {
            err << "peparser: " << e.what() << '\n';
            return kExitIoError;
        }
        err << "peparser: report written to " << *opt.output << '\n';
    } else {
        out << text;
        out.flush();
    }
    return report.pe.is_pe ? kExitOk : kExitNotPe;
}

}  // namespace peparser::cli
