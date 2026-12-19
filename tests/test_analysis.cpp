// SPDX-License-Identifier: MIT
// Tests for heuristic indicators and file identification.
#include <algorithm>
#include <random>
#include <string>

#include "pe_builder.hpp"
#include "peparser/analysis.hpp"
#include "peparser/hash.hpp"
#include "test_framework.hpp"

using namespace peparser;
using namespace peparser::testing;

namespace {

constexpr std::int64_t kNow = 1735689600;  // 2025-01-01

AnalysisReport run(const std::vector<std::uint8_t>& image) {
    AnalysisOptions opt;
    opt.reference_time = kNow;
    return analyze(image, "test.exe", opt);
}

const Finding* find(const AnalysisReport& r, const std::string& id) {
    const auto it = std::find_if(r.findings.begin(), r.findings.end(), [&](const Finding& f) { return f.id == id; });
    return it == r.findings.end() ? nullptr : &*it;
}

std::vector<std::uint8_t> random_bytes(std::size_t n) {
    std::mt19937 rng(42);
    std::vector<std::uint8_t> out(n);
    for (auto& b : out) b = static_cast<std::uint8_t>(rng());
    return out;
}

}  // namespace

TEST_CASE(clean_image_has_no_significant_findings) {
    const auto r = run(default_builder().build());
    const auto counts = count_by_severity(r.findings);
    CHECK_EQ(counts[static_cast<std::size_t>(Severity::High)], std::size_t{0});
    CHECK_EQ(counts[static_cast<std::size_t>(Severity::Medium)], std::size_t{0});
    CHECK_EQ(counts[static_cast<std::size_t>(Severity::Low)], std::size_t{0});
    for (const auto& f : r.findings) std::cerr << "      finding: " << f.id << '\n';
    CHECK(r.findings.empty());
}

TEST_CASE(file_information_is_filled) {
    const auto image = default_builder().build();
    const auto r = run(image);
    CHECK_EQ(r.file.name, std::string("test.exe"));
    CHECK_EQ(r.file.size, static_cast<std::uint64_t>(image.size()));
    CHECK_EQ(r.file.sha256, sha256_hex(image));
    CHECK_EQ(r.file.md5.size(), std::size_t{32});
    CHECK_EQ(r.file.format, std::string("PE32+"));
    CHECK_EQ(r.file.architecture, std::string("x86-64 (AMD64)"));
    CHECK_EQ(r.file.type, std::string("PE32+ executable (Windows Console), x86-64 (AMD64)"));

    auto dll = default_builder(false);
    dll.is_dll = true;
    dll.subsystem = 2;
    CHECK_EQ(run(dll.build()).file.type, std::string("PE32 DLL (Windows GUI), x86 (i386)"));
}

TEST_CASE(high_entropy_section_is_flagged) {
    auto b = default_builder();
    b.sections.push_back({".blob", scn::kCntInitializedData | scn::kMemRead, random_bytes(8192), 0});
    const auto r = run(b.build());
    const auto* f = find(r, "SECTION_HIGH_ENTROPY");
    REQUIRE(f != nullptr);
    CHECK(f->category == FindingCategory::Indicator);
    CHECK(f->severity == Severity::Low);  // Data section.
    CHECK(f->description.find(".blob") != std::string::npos);

    // Executable high-entropy data weighs more; debug data weighs less.
    auto exec = default_builder();
    exec.sections.push_back({".code2", scn::kCntCode | scn::kMemExecute | scn::kMemRead, random_bytes(8192), 0});
    const auto exec_report = run(exec.build());
    const auto* fe = find(exec_report, "SECTION_HIGH_ENTROPY");
    REQUIRE(fe != nullptr);
    CHECK(fe->severity == Severity::Medium);
    auto dbg = default_builder();
    dbg.sections.push_back(
        {".zdebug", scn::kCntInitializedData | scn::kMemRead | scn::kMemDiscardable, random_bytes(8192), 0});
    const auto dbg_report = run(dbg.build());
    const auto* fd = find(dbg_report, "SECTION_HIGH_ENTROPY");
    REQUIRE(fd != nullptr);
    CHECK(fd->severity == Severity::Info);

    AnalysisOptions strict;
    strict.reference_time = kNow;
    strict.high_entropy_threshold = 8.0;
    const auto relaxed = analyze(b.build(), "x", strict);
    CHECK(find(relaxed, "SECTION_HIGH_ENTROPY") == nullptr);
}

TEST_CASE(writable_executable_and_packer_sections) {
    auto b = default_builder();
    b.sections[0].name = "UPX1";
    b.sections[0].characteristics |= scn::kMemWrite;
    b.sections.insert(
        b.sections.begin(),
        {"UPX0", scn::kCntUninitializedData | scn::kMemExecute | scn::kMemRead | scn::kMemWrite, {}, 0x8000});
    b.entry_point = 0x9000;  // Inside UPX1, the second section.
    const auto r = run(b.build());
    CHECK(find(r, "SECTION_WX") != nullptr);
    CHECK(find(r, "SECTION_NAME_PACKER") != nullptr);
    CHECK(find(r, "SECTION_EXEC_NO_RAW_DATA") != nullptr);
    CHECK(find(r, "SECTION_EXEC_WITHOUT_CODE_FLAG") != nullptr);
}

TEST_CASE(entry_point_indicators) {
    auto b = default_builder();
    b.entry_point = 0x2000;  // .data, not executable
    CHECK(find(run(b.build()), "ENTRY_POINT_NOT_EXECUTABLE") != nullptr);

    b.entry_point = 0x100;  // Inside the headers.
    CHECK(find(run(b.build()), "ENTRY_POINT_IN_HEADERS") != nullptr);

    auto last = default_builder();
    last.pdb_path.reset();
    last.imports.clear();
    last.sections.push_back({".stub", scn::kMemExecute | scn::kMemRead, {0xC3}, 0});
    last.entry_point = 0x3000;
    const auto r = run(last.build());
    CHECK(find(r, "ENTRY_POINT_IN_LAST_SECTION") != nullptr);
    CHECK(find(r, "NO_IMPORTS") != nullptr);
}

TEST_CASE(dynamic_resolution_imports) {
    auto b = default_builder();
    b.imports = {{"KERNEL32.dll", {"LoadLibraryA", "GetProcAddress", "VirtualAlloc"}, {}}};
    CHECK(find(run(b.build()), "MINIMAL_IMPORTS_DYNAMIC_RESOLUTION") != nullptr);
}

TEST_CASE(timestamp_indicators) {
    auto b = default_builder();
    b.timestamp = 0;
    CHECK(find(run(b.build()), "TIMESTAMP_ZERO") != nullptr);
    b.timestamp = static_cast<std::uint32_t>(kNow + 86400 * 400);
    CHECK(find(run(b.build()), "TIMESTAMP_IN_FUTURE") != nullptr);
    b.timestamp = 1000;
    CHECK(find(run(b.build()), "TIMESTAMP_BEFORE_PE_ERA") != nullptr);
}

TEST_CASE(checksum_mismatch_and_mitigations) {
    auto b = default_builder();
    b.dll_characteristics = 0;
    auto image = b.build();
    image[image.size() - 1] ^= 0xFF;  // Modify after checksum was computed.
    const auto r = run(image);
    const auto* f = find(r, "CHECKSUM_MISMATCH");
    REQUIRE(f != nullptr);
    CHECK(f->severity == Severity::Info);
    CHECK(find(r, "MITIGATIONS_DISABLED") != nullptr);
}

TEST_CASE(overlay_and_signature_indicators) {
    auto b = default_builder();
    b.overlay = random_bytes(4096);
    b.certificate = std::vector<std::uint8_t>(16, 0x30);
    const auto r = run(b.build());
    const auto* overlay = find(r, "OVERLAY_PRESENT");
    REQUIRE(overlay != nullptr);
    CHECK(overlay->severity == Severity::Low);  // High-entropy overlay.
    const auto* cert = find(r, "CERTIFICATE_TABLE_PRESENT");
    REQUIRE(cert != nullptr);
    CHECK(cert->description.find("NOT verify") != std::string::npos);
}

TEST_CASE(every_finding_is_explained) {
    auto b = default_builder();
    b.timestamp = 0;
    b.sections.push_back({"\x01\x02", scn::kMemExecute | scn::kMemWrite | scn::kMemRead, random_bytes(4096), 0});
    b.overlay = {1, 2, 3};
    const auto r = run(b.build());
    CHECK(r.findings.size() >= 4);
    for (const auto& f : r.findings) {
        CHECK(!f.id.empty());
        CHECK(!f.title.empty());
        CHECK(f.description.size() > 40);
    }
    CHECK(find(r, "SECTION_NAME_UNUSUAL") != nullptr);
}

TEST_CASE(non_pe_files_are_identified) {
    CHECK_EQ(identify_non_pe({}), std::string("Empty file"));
    const std::vector<std::uint8_t> pdf = {'%', 'P', 'D', 'F', '-', '1'};
    CHECK_EQ(identify_non_pe(pdf), std::string("PDF document (not a PE file)"));
    const std::vector<std::uint8_t> junk = {1, 2, 3, 4};
    const auto r = run(junk);
    CHECK(!r.pe.is_pe);
    CHECK_EQ(r.file.type, std::string("Unknown format (not a PE file)"));
    CHECK(r.file.format.empty());
}

TEST_CASE(strings_are_extracted_only_on_request) {
    const auto image = default_builder().build();
    CHECK(!run(image).strings.has_value());
    AnalysisOptions opt;
    opt.extract_strings = true;
    const auto r = analyze(image, "x", opt);
    REQUIRE(r.strings.has_value());
    const auto& list = r.strings->strings;
    CHECK(std::any_of(list.begin(), list.end(),
                      [](const ExtractedString& s) { return s.text == "Hello from a synthetic PE test image"; }));
}
