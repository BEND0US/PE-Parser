// SPDX-License-Identifier: MIT
// Tests for command-line parsing and the end-to-end CLI flow.
#include <filesystem>
#include <fstream>
#include <random>
#include <sstream>
#include <string>

#include "cli.hpp"
#include "json_check.hpp"
#include "pe_builder.hpp"
#include "peparser/file_io.hpp"
#include "test_framework.hpp"

using namespace peparser;
using namespace peparser::cli;
namespace fs = std::filesystem;

namespace {

struct TempDir {
    fs::path path;
    TempDir() {
        path = fs::temp_directory_path() / ("peparser_test_" + std::to_string(std::random_device{}()));
        fs::create_directories(path);
    }
    ~TempDir() {
        std::error_code ec;
        fs::remove_all(path, ec);
    }
    TempDir(const TempDir&) = delete;
    TempDir& operator=(const TempDir&) = delete;
};

void write_binary(const fs::path& p, const std::vector<std::uint8_t>& data) {
    std::ofstream out(p, std::ios::binary);
    out.write(reinterpret_cast<const char*>(data.data()), static_cast<std::streamsize>(data.size()));
}

struct RunResult {
    int code;
    std::string out;
    std::string err;
};

RunResult run_cli(std::vector<std::string> args) {
    std::vector<std::string_view> views(args.begin(), args.end());
    std::ostringstream out;
    std::ostringstream err;
    const int code = run(views, out, err);
    return {code, out.str(), err.str()};
}

}  // namespace

TEST_CASE(cli_parses_options) {
    const auto p =
        parse_arguments({"-f", "json", "--output=out.json", "--strings", "--min-string-length", "8", "--max-strings=50",
                         "--entropy-threshold", "6.5", "--max-file-size", "10", "file.exe"});
    REQUIRE(p.options.has_value());
    const auto& o = *p.options;
    CHECK(o.format == ReportFormat::Json);
    CHECK_EQ(o.output.value(), std::string("out.json"));
    CHECK(o.extract_strings);
    CHECK_EQ(o.min_string_length, std::size_t{8});
    CHECK_EQ(o.max_strings, std::size_t{50});
    CHECK_EQ(o.entropy_threshold, 6.5);
    CHECK_EQ(o.max_file_size_mib, 10ULL);
    CHECK_EQ(o.input, std::string("file.exe"));

    const auto dashdash = parse_arguments({"--", "-weird-name.exe"});
    REQUIRE(dashdash.options.has_value());
    CHECK_EQ(dashdash.options->input, std::string("-weird-name.exe"));
}

TEST_CASE(cli_rejects_invalid_arguments) {
    CHECK(!parse_arguments({}).options);
    CHECK(!parse_arguments({"-f"}).options);
    CHECK(!parse_arguments({"-f", "xml", "a"}).options);
    CHECK(!parse_arguments({"a", "b"}).options);
    CHECK(!parse_arguments({"--bogus", "a"}).options);
    CHECK(!parse_arguments({"--min-string-length", "1", "a"}).options);
    CHECK(!parse_arguments({"--min-string-length", "abc", "a"}).options);
    CHECK(!parse_arguments({"--entropy-threshold", "9", "a"}).options);
    CHECK(!parse_arguments({"--entropy-threshold", "nan", "a"}).options);
    CHECK(!parse_arguments({"--max-file-size", "0", "a"}).options);
    CHECK(!parse_arguments({"--strings=yes", "a"}).options);
    CHECK(parse_arguments({"--help"}).options.has_value());
    CHECK(parse_arguments({"-V"}).options.has_value());
}

TEST_CASE(cli_help_version_and_usage_errors) {
    const auto help = run_cli({"--help"});
    CHECK_EQ(help.code, static_cast<int>(kExitOk));
    CHECK(help.out.find("Usage: peparser") != std::string::npos);
    const auto version = run_cli({"--version"});
    CHECK_EQ(version.code, static_cast<int>(kExitOk));
    CHECK(version.out.rfind("peparser ", 0) == 0);
    const auto bad = run_cli({"--nope"});
    CHECK_EQ(bad.code, static_cast<int>(kExitUsage));
    CHECK(bad.err.find("unknown option") != std::string::npos);
}

TEST_CASE(cli_analyses_file_and_writes_reports) {
    TempDir dir;
    const auto exe = dir.path / "sample.exe";
    write_binary(exe, testing::default_builder().build());

    const auto text = run_cli({exe.string()});
    CHECK_EQ(text.code, static_cast<int>(kExitOk));
    CHECK(text.out.find("PE32+ executable") != std::string::npos);

    const auto json_path = dir.path / "report.json";
    const auto json = run_cli({"-f", "json", "-o", json_path.string(), exe.string()});
    CHECK_EQ(json.code, static_cast<int>(kExitOk));
    CHECK(json.out.empty());
    std::ifstream in(json_path);
    const std::string content((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    CHECK(testing::is_valid_json(content));
    CHECK(content.find("\"sample.exe\"") != std::string::npos);

    const auto md = run_cli({"--format=markdown", exe.string()});
    CHECK(md.out.rfind("# PE Analysis Report", 0) == 0);
}

TEST_CASE(cli_exit_codes_for_errors_and_non_pe) {
    TempDir dir;
    const auto missing = run_cli({(dir.path / "missing.exe").string()});
    CHECK_EQ(missing.code, static_cast<int>(kExitIoError));

    const auto directory = run_cli({dir.path.string()});
    CHECK_EQ(directory.code, static_cast<int>(kExitIoError));

    const auto text_file = dir.path / "notes.txt";
    write_binary(text_file, {'h', 'e', 'l', 'l', 'o'});
    const auto not_pe = run_cli({text_file.string()});
    CHECK_EQ(not_pe.code, static_cast<int>(kExitNotPe));
    CHECK(not_pe.out.find("not a PE file") != std::string::npos);
}

TEST_CASE(cli_refuses_to_overwrite_input) {
    TempDir dir;
    const auto exe = dir.path / "keep.exe";
    const auto image = testing::default_builder().build();
    write_binary(exe, image);
    const auto r = run_cli({"-o", exe.string(), exe.string()});
    CHECK_EQ(r.code, static_cast<int>(kExitUsage));
    CHECK(read_file(exe) == image);  // Input untouched.
}

TEST_CASE(cli_enforces_max_file_size) {
    TempDir dir;
    const auto big = dir.path / "big.bin";
    write_binary(big, std::vector<std::uint8_t>(2 * 1024 * 1024, 0));
    const auto r = run_cli({"--max-file-size", "1", big.string()});
    CHECK_EQ(r.code, static_cast<int>(kExitIoError));
    CHECK(r.err.find("larger than the limit") != std::string::npos);
}
