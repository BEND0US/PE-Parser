// SPDX-License-Identifier: MIT
// Tests for the text, JSON and Markdown renderers.
#include <string>

#include "json_check.hpp"
#include "pe_builder.hpp"
#include "peparser/report.hpp"
#include "test_framework.hpp"

using namespace peparser;
using namespace peparser::testing;

namespace {

AnalysisReport sample_report(PeBuilder b = default_builder(), bool strings = false) {
    AnalysisOptions opt;
    opt.reference_time = 1735689600;
    opt.extract_strings = strings;
    return analyze(b.build(), "sample.exe", opt);
}

bool contains(const std::string& haystack, const std::string& needle) {
    return haystack.find(needle) != std::string::npos;
}

/// An image whose names contain terminal escapes, bidi overrides, Markdown
/// and JSON metacharacters and invalid UTF-8.
PeBuilder hostile_builder() {
    auto b = default_builder();
    b.sections[1].name = "\x1b[2J|*";
    b.imports.push_back(
        {"evil\xE2\x80\xAE"
         "lld.exe",
         {"Func\"<script>`", "\xFF\xFE"},
         {}});
    b.pdb_path = std::string("C:\\x\x07\x1b]0;pwned\x07.pdb");
    b.is_dll = true;
    b.exports = ExportSpec{"x|y.dll", 1, {{"[link](http://x)", 0, ""}}};
    return b;
}

}  // namespace

TEST_CASE(parse_report_format_names) {
    CHECK(parse_report_format("text") == ReportFormat::Text);
    CHECK(parse_report_format("json") == ReportFormat::Json);
    CHECK(parse_report_format("md") == ReportFormat::Markdown);
    CHECK(parse_report_format("markdown") == ReportFormat::Markdown);
    CHECK(!parse_report_format("xml").has_value());
}

TEST_CASE(text_report_contains_all_sections) {
    const auto text = render_text(sample_report(default_builder(), true));
    for (const char* heading : {"FILE INFORMATION", "DOS HEADER", "COFF HEADER", "OPTIONAL HEADER", "DATA DIRECTORIES",
                                "SECTIONS (4)", "IMPORTS (1 modules, 3 functions)", "EXPORTS", "RESOURCES",
                                "DEBUG DIRECTORY (1)", "DIGITAL SIGNATURE", "OVERLAY", "FINDINGS", "STRINGS"}) {
        CHECK(contains(text, heading));
    }
    CHECK(contains(text, "KERNEL32.dll"));
    CHECK(contains(text, "ExitProcess"));
    CHECK(contains(text, "sample.pdb"));
    CHECK(contains(text, "not a malware verdict"));
}

TEST_CASE(json_report_is_valid_and_complete) {
    const auto json = render_json(sample_report(default_builder(), true));
    CHECK(is_valid_json(json));
    for (const char* key :
         {"\"schema_version\"", "\"file\"", "\"sha256\"", "\"dos_header\"", "\"coff_header\"", "\"optional_header\"",
          "\"data_directories\"", "\"sections\"", "\"imports\"", "\"exports\"", "\"resources\"", "\"debug\"",
          "\"signature\"", "\"overlay\"", "\"summary\"", "\"findings\"", "\"strings\"", "\"disclaimer\""}) {
        CHECK(contains(json, key));
    }
    CHECK(contains(json, "\"dll\": \"KERNEL32.dll\""));
}

TEST_CASE(json_report_for_non_pe_and_broken_files_is_valid) {
    const std::vector<std::uint8_t> junk = {'M', 'Z', 0, 0};
    CHECK(is_valid_json(render_json(analyze(junk, "junk", {}))));
    CHECK(is_valid_json(render_json(analyze({}, "", {}))));
    auto image = default_builder().build();
    image.resize(0x300);
    CHECK(is_valid_json(render_json(analyze(image, "cut", {}))));
}

TEST_CASE(hostile_strings_are_escaped_in_every_format) {
    const auto report = sample_report(hostile_builder(), true);
    const auto text = render_text(report);
    const auto md = render_markdown(report);
    const auto json = render_json(report);

    for (const auto* out : {&text, &md}) {
        CHECK(!contains(*out, "\x1b"));  // No raw escape characters.
        CHECK(!contains(*out, "\x07"));
        CHECK(!contains(*out, "\xE2\x80\xAE"));  // No raw bidi override.
        CHECK(contains(*out, "\\x1b"));
        CHECK(contains(*out, "\\u{202e}"));
    }
    CHECK(!contains(md, "<script>"));
    CHECK(contains(md, "\\<script\\>"));
    CHECK(contains(md, "x\\|y.dll"));
    CHECK(!contains(md, "[link](http"));

    CHECK(is_valid_json(json));
    CHECK(!contains(json, "\x1b"));
    CHECK(contains(json, "\\u001b"));
    CHECK(contains(json, "Func\\\"<script>`"));
}

TEST_CASE(markdown_report_structure) {
    const auto md = render_markdown(sample_report());
    CHECK(md.rfind("# PE Analysis Report: sample.exe", 0) == 0);
    for (const char* heading : {"## File Information", "## PE Headers", "### COFF Header", "### Optional Header",
                                "### Data Directories", "## Sections", "## Imports", "## Exports", "## Resources",
                                "## Debug Directory", "## Digital Signature", "## Overlay", "## Findings"}) {
        CHECK(contains(md, heading));
    }
    CHECK(contains(md, "| Property | Value |"));
}

TEST_CASE(render_dispatches_by_format) {
    const auto r = sample_report();
    CHECK(render(r, ReportFormat::Json) == render_json(r));
    CHECK(render(r, ReportFormat::Markdown) == render_markdown(r));
    CHECK(render(r, ReportFormat::Text) == render_text(r));
}
