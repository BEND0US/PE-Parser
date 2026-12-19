// SPDX-License-Identifier: MIT
// Positive tests: well-formed synthetic images must be parsed completely
// and without structural findings.
#include <algorithm>
#include <string>

#include "pe_builder.hpp"
#include "peparser/pe_parser.hpp"
#include "test_framework.hpp"

using namespace peparser;
using namespace peparser::testing;

namespace {

bool has_finding(const PeFile& pe, const std::string& id) {
    return std::any_of(pe.findings.begin(), pe.findings.end(), [&](const Finding& f) { return f.id == id; });
}

void print_findings(const PeFile& pe) {
    for (const auto& f : pe.findings) std::cerr << "      unexpected finding: " << f.id << '\n';
}

}  // namespace

TEST_CASE(parses_valid_pe32_plus_headers) {
    const auto image = default_builder(true).build();
    const auto pe = parse_pe(image);
    REQUIRE(pe.is_pe);
    CHECK(pe.has_dos_header && pe.has_pe_signature);
    CHECK(pe.is_pe32_plus());
    CHECK_EQ(pe.dos.e_magic, kDosMagic);
    CHECK_EQ(pe.dos.e_lfanew, 0x80U);
    CHECK_EQ(pe.coff.machine, 0x8664);
    CHECK_EQ(pe.coff.number_of_sections, 4);  // .text .data .rdata .idata
    CHECK_EQ(pe.coff.time_date_stamp, 0x65A1B2C3U);
    REQUIRE(pe.optional.has_value());
    const auto& o = *pe.optional;
    CHECK_EQ(o.magic, kPe32PlusMagic);
    CHECK_EQ(o.image_base, 0x140000000ULL);
    CHECK_EQ(o.section_alignment, 0x1000U);
    CHECK_EQ(o.file_alignment, 0x200U);
    CHECK_EQ(o.address_of_entry_point, 0x1000U);
    CHECK_EQ(o.data_directories.size(), std::size_t{16});
    CHECK(!o.base_of_data.has_value());
    CHECK(pe.findings.empty());
    if (!pe.findings.empty())
        print_findings(pe);
}

TEST_CASE(parses_valid_pe32_headers) {
    const auto image = default_builder(false).build();
    const auto pe = parse_pe(image);
    REQUIRE(pe.is_pe);
    CHECK(!pe.is_pe32_plus());
    CHECK_EQ(pe.coff.machine, 0x014C);
    REQUIRE(pe.optional.has_value());
    CHECK(pe.optional->base_of_data.has_value());
    CHECK_EQ(pe.optional->image_base, 0x400000ULL);
    CHECK(pe.findings.empty());
    if (!pe.findings.empty())
        print_findings(pe);
}

TEST_CASE(parses_sections_with_entropy) {
    const auto pe = parse_pe(default_builder().build());
    REQUIRE(pe.sections.size() == 4);
    const auto& text = pe.sections[0];
    CHECK_EQ(text.name, std::string(".text"));
    CHECK_EQ(text.virtual_address, 0x1000U);
    CHECK_EQ(text.size_of_raw_data, 0x200U);
    CHECK_EQ(text.pointer_to_raw_data, 0x400U);
    CHECK((text.characteristics & scn::kMemExecute) != 0);
    CHECK_EQ(text.entropy_sample_size, 0x200ULL);
    CHECK(text.entropy > 0.0 && text.entropy < 2.0);  // Mostly zero padding.
    CHECK_EQ(pe.sections[1].name, std::string(".data"));
    CHECK_EQ(pe.sections[3].name, std::string(".idata"));
}

TEST_CASE(parses_imports_by_name_and_ordinal) {
    for (const bool plus : {true, false}) {
        auto b = default_builder(plus);
        b.imports.push_back({"USER32.dll", {"MessageBoxW"}, {17, 42}});
        const auto pe = parse_pe(b.build());
        REQUIRE(pe.imports.size() == 2);
        CHECK_EQ(pe.imports[0].dll_name, std::string("KERNEL32.dll"));
        REQUIRE(pe.imports[0].functions.size() == 3);
        CHECK_EQ(pe.imports[0].functions[0].name, std::string("ExitProcess"));
        CHECK_EQ(pe.imports[0].functions[2].name, std::string("WriteFile"));
        const auto& user32 = pe.imports[1];
        CHECK_EQ(user32.dll_name, std::string("USER32.dll"));
        REQUIRE(user32.functions.size() == 3);
        CHECK_EQ(user32.functions[0].name, std::string("MessageBoxW"));
        CHECK(!user32.functions[0].ordinal.has_value());
        REQUIRE(user32.functions[1].ordinal.has_value());
        CHECK_EQ(*user32.functions[1].ordinal, 17);
        CHECK_EQ(*user32.functions[2].ordinal, 42);
        CHECK(pe.findings.empty());
    }
}

TEST_CASE(parses_exports_including_forwarders_and_ordinals) {
    auto b = default_builder();
    b.is_dll = true;
    b.exports = ExportSpec{
        "sample.dll", 5, {{"Zeta", 0x1004, ""}, {"Alpha", 0x1008, ""}, {"", 0x100C, ""}, {"Fwd", 0, "NTDLL.RtlZero"}}};
    const auto pe = parse_pe(b.build());
    REQUIRE(pe.exports.has_value());
    const auto& e = *pe.exports;
    CHECK_EQ(e.dll_name, std::string("sample.dll"));
    CHECK_EQ(e.ordinal_base, 5U);
    CHECK_EQ(e.number_of_functions, 4U);
    CHECK_EQ(e.number_of_names, 3U);
    REQUIRE(e.functions.size() == 4);
    CHECK_EQ(e.functions[0].ordinal, 5U);
    CHECK_EQ(e.functions[0].name, std::string("Zeta"));
    CHECK_EQ(e.functions[0].rva, 0x1004U);
    CHECK_EQ(e.functions[1].name, std::string("Alpha"));
    CHECK(e.functions[2].name.empty());
    CHECK_EQ(e.functions[2].ordinal, 7U);
    CHECK_EQ(e.functions[3].forwarder, std::string("NTDLL.RtlZero"));
    CHECK(pe.is_dll());
    CHECK(pe.findings.empty());
    if (!pe.findings.empty())
        print_findings(pe);
}

TEST_CASE(parses_resource_tree) {
    auto b = default_builder();
    b.resources.push_back({10, "CONFIG", 0, 1033, {1, 2, 3, 4}});
    b.resources.push_back({24, "", 1, 1033, std::vector<std::uint8_t>(100, 'x')});
    b.resources.push_back({10, "", 7, 1055, {9}});
    const auto pe = parse_pe(b.build());
    REQUIRE(pe.resources.size() == 3);
    CHECK_EQ(pe.resources[0].type, std::string("RT_RCDATA"));
    CHECK_EQ(pe.resources[0].name, std::string("CONFIG"));
    CHECK_EQ(pe.resources[0].language, std::string("1033"));
    CHECK_EQ(pe.resources[0].size, 4U);
    CHECK_EQ(pe.resources[1].name, std::string("7"));
    CHECK_EQ(pe.resources[1].language, std::string("1055"));
    CHECK_EQ(pe.resources[2].type, std::string("RT_MANIFEST"));
    CHECK_EQ(pe.resources[2].size, 100U);
    CHECK(pe.findings.empty());
}

TEST_CASE(parses_codeview_debug_information) {
    const auto pe = parse_pe(default_builder().build());
    REQUIRE(pe.debug.size() == 1);
    const auto& d = pe.debug[0];
    CHECK_EQ(d.type, 2U);
    REQUIRE(d.codeview.has_value());
    CHECK_EQ(d.codeview->signature, std::string("RSDS"));
    CHECK_EQ(d.codeview->guid, std::string("13121110-1514-1716-1819-1A1B1C1D1E1F"));
    CHECK_EQ(d.codeview->age, 1U);
    CHECK_EQ(d.codeview->pdb_path, std::string("C:\\build\\sample\\sample.pdb"));
}

TEST_CASE(parses_certificate_table_and_overlay) {
    auto b = default_builder();
    b.overlay = std::vector<std::uint8_t>(300, 0xAB);
    b.certificate = std::vector<std::uint8_t>(64, 0x30);
    const auto image = b.build();
    const auto pe = parse_pe(image);
    REQUIRE(pe.security.has_value());
    REQUIRE(pe.security->certificates.size() == 1);
    CHECK_EQ(pe.security->certificates[0].revision, 0x0200);
    CHECK_EQ(pe.security->certificates[0].certificate_type, 0x0002);
    CHECK_EQ(pe.security->certificates[0].length, 72U);
    REQUIRE(pe.overlay.has_value());
    // The overlay excludes the certificate table and its alignment padding is
    // counted as overlay bytes before it.
    CHECK(pe.overlay->size >= 300 && pe.overlay->size < 308);
    CHECK(pe.findings.empty());
}

TEST_CASE(certificate_at_end_is_not_overlay) {
    auto b = default_builder();
    b.certificate = std::vector<std::uint8_t>(64, 0x30);
    const auto pe = parse_pe(b.build());
    CHECK(pe.security.has_value());
    CHECK(!pe.overlay.has_value());
}

TEST_CASE(checksum_is_computed_and_matches_builder) {
    const auto image = default_builder().build();
    const auto pe = parse_pe(image);
    REQUIRE(pe.computed_checksum.has_value());
    CHECK_EQ(*pe.computed_checksum, pe.optional->checksum);
    CHECK(pe.optional->checksum != 0);
}

TEST_CASE(rva_mapping_respects_section_bounds) {
    auto b = default_builder();
    b.sections[1].virtual_size = 0x3000;  // .data: raw 0x200, virtual 0x3000
    const auto image = b.build();
    const auto pe = parse_pe(image);
    REQUIRE(pe.sections.size() >= 2);
    const auto& data = pe.sections[1];
    const auto m = map_rva(pe, data.virtual_address + 0x10);
    REQUIRE(m.has_value());
    CHECK_EQ(m->offset, std::uint64_t{data.pointer_to_raw_data} + 0x10);
    CHECK_EQ(m->available, 0x200ULL - 0x10);
    // Inside the section but past its raw data: zero-filled, not in the file.
    CHECK(!map_rva(pe, data.virtual_address + 0x800).has_value());
    // Headers map 1:1.
    REQUIRE(map_rva(pe, 0x10).has_value());
    CHECK_EQ(map_rva(pe, 0x10)->offset, 0x10ULL);
    // Beyond the image.
    CHECK(!map_rva(pe, 0x7FFFFFFF).has_value());
    CHECK(!rva_to_offset(pe, data.virtual_address, 0x201).has_value());
    CHECK(rva_to_offset(pe, data.virtual_address, 0x200).has_value());
}

TEST_CASE(dos_only_file_is_not_pe) {
    auto image = default_builder().build();
    image[0x80] = 'N';
    image[0x81] = 'E';
    const auto pe = parse_pe(image);
    CHECK(pe.has_dos_header);
    CHECK(!pe.has_pe_signature);
    CHECK(!pe.is_pe);
    CHECK(has_finding(pe, "PE_SIGNATURE_MISSING"));
}

TEST_CASE(resolves_gnu_long_section_names) {
    auto image = default_builder().build();
    const auto h = locate_headers(image);
    // Append a COFF string table: 4-byte size followed by NUL-terminated names.
    const auto table = static_cast<std::uint32_t>(image.size());
    const std::string names = ".zdebug_info";
    put_u32(image, table, static_cast<std::uint32_t>(4 + names.size() + 1));
    image.insert(image.end(), names.begin(), names.end());
    image.push_back(0);
    put_u32(image, h.coff + 8, table);  // PointerToSymbolTable
    put_u32(image, h.coff + 12, 0);     // NumberOfSymbols
    const char raw[8] = {'/', '4', 0, 0, 0, 0, 0, 0};
    std::copy(raw, raw + 8, image.begin() + static_cast<std::ptrdiff_t>(h.section_table + 40));

    const auto pe = parse_pe(image);
    REQUIRE(pe.sections.size() >= 2);
    CHECK_EQ(pe.sections[1].name, std::string(".zdebug_info"));
    CHECK_EQ(pe.sections[1].raw_name, std::string("/4"));

    // Offsets outside the string table are left unresolved.
    std::copy(std::begin("/999"), std::begin("/999") + 4,
              image.begin() + static_cast<std::ptrdiff_t>(h.section_table + 40));
    CHECK_EQ(parse_pe(image).sections[1].name, std::string("/999"));
}
