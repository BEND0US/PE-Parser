// SPDX-License-Identifier: MIT
// Negative tests: truncated, corrupted and deliberately hostile inputs. The
// parser must never crash, read out of bounds (verified under ASan/UBSan),
// hang, or allocate unbounded memory; it must report what is wrong.
#include <algorithm>
#include <cstdint>
#include <random>
#include <string>
#include <vector>

#include "pe_builder.hpp"
#include "peparser/analysis.hpp"
#include "peparser/pe_parser.hpp"
#include "peparser/report.hpp"
#include "test_framework.hpp"

using namespace peparser;
using namespace peparser::testing;

namespace {

bool has_finding(const PeFile& pe, const std::string& id) {
    return std::any_of(pe.findings.begin(), pe.findings.end(), [&](const Finding& f) { return f.id == id; });
}

/// Runs the whole pipeline, including every renderer, to exercise all code
/// paths that touch parsed data.
void full_pipeline(const std::vector<std::uint8_t>& image) {
    AnalysisOptions opt;
    opt.extract_strings = true;
    opt.reference_time = 1700000000;
    const auto report = analyze(image, "fuzz.bin", opt);
    (void)render_text(report);
    (void)render_json(report);
    (void)render_markdown(report);
}

std::vector<std::uint8_t> rich_image() {
    auto b = default_builder();
    b.is_dll = true;
    b.imports.push_back({"USER32.dll", {"MessageBoxW"}, {3}});
    b.exports = ExportSpec{"rich.dll", 1, {{"Run", 0, ""}, {"Fwd", 0, "NTDLL.Rtl"}, {"", 0, ""}}};
    b.resources.push_back({16, "", 1, 1033, std::vector<std::uint8_t>(64, 1)});
    b.resources.push_back({10, "BLOB", 0, 1033, {1, 2, 3}});
    b.certificate = std::vector<std::uint8_t>(40, 0x30);
    b.overlay = {0xDE, 0xAD};
    return b.build();
}

}  // namespace

TEST_CASE(empty_and_tiny_inputs) {
    for (std::size_t n = 0; n < 70; ++n) {
        std::vector<std::uint8_t> buf(n, 0);
        if (n >= 2) {
            buf[0] = 'M';
            buf[1] = 'Z';
        }
        const auto pe = parse_pe(buf);
        CHECK(!pe.is_pe);
        full_pipeline(buf);
    }
    std::vector<std::uint8_t> two = {'M', 'Z'};
    CHECK(has_finding(parse_pe(two), "DOS_HEADER_TRUNCATED"));
}

TEST_CASE(non_mz_file_is_rejected_quietly) {
    const std::vector<std::uint8_t> elf = {0x7F, 'E', 'L', 'F', 2, 1, 1, 0};
    const auto pe = parse_pe(elf);
    CHECK(!pe.has_dos_header);
    CHECK(pe.findings.empty());
    CHECK_EQ(identify_non_pe(elf), std::string("ELF binary (not a PE file)"));
}

TEST_CASE(e_lfanew_out_of_bounds) {
    auto image = default_builder().build();
    put_u32(image, 0x3C, 0xFFFFFFF0);
    const auto pe = parse_pe(image);
    CHECK(!pe.is_pe);
    CHECK(has_finding(pe, "E_LFANEW_OUT_OF_BOUNDS"));
}

TEST_CASE(e_lfanew_overlapping_dos_header) {
    std::vector<std::uint8_t> image(0x400, 0);
    put_u16(image, 0, kDosMagic);
    put_u32(image, 0x3C, 0x04);
    put_u32(image, 0x04, kPeSignature);
    const auto pe = parse_pe(image);
    CHECK(pe.has_pe_signature);
    CHECK(has_finding(pe, "E_LFANEW_OVERLAPS_DOS_HEADER"));
    full_pipeline(image);
}

TEST_CASE(every_truncation_of_a_valid_image_is_safe) {
    const auto image = rich_image();
    for (std::size_t len = 0; len <= image.size(); ++len) {
        const std::vector<std::uint8_t> prefix(image.begin(), image.begin() + static_cast<std::ptrdiff_t>(len));
        const auto pe = parse_pe(prefix);
        if (pe.is_pe) {
            CHECK(pe.optional.has_value());
        }
        if (len % 7 == 0 || len < 1024) {
            full_pipeline(prefix);
        }
    }
    const auto headers_only = std::vector<std::uint8_t>(image.begin(), image.begin() + 0x200);
    CHECK(has_finding(parse_pe(headers_only), "SECTION_RAW_DATA_OUT_OF_FILE"));
}

TEST_CASE(truncated_coff_and_optional_header) {
    const auto image = default_builder().build();
    const auto h = locate_headers(image);
    const std::vector<std::uint8_t> coff_cut(image.begin(), image.begin() + static_cast<std::ptrdiff_t>(h.coff + 10));
    CHECK(has_finding(parse_pe(coff_cut), "COFF_HEADER_TRUNCATED"));
    const std::vector<std::uint8_t> opt_cut(image.begin(),
                                            image.begin() + static_cast<std::ptrdiff_t>(h.optional + 50));
    const auto pe = parse_pe(opt_cut);
    CHECK(!pe.is_pe);
    CHECK(has_finding(pe, "OPTIONAL_HEADER_TRUNCATED"));
}

TEST_CASE(invalid_optional_header_magic) {
    auto image = default_builder().build();
    put_u16(image, locate_headers(image).optional, 0x0107);  // ROM image
    const auto pe = parse_pe(image);
    CHECK(!pe.is_pe);
    CHECK(has_finding(pe, "OPTIONAL_HEADER_BAD_MAGIC"));
    full_pipeline(image);
}

TEST_CASE(optional_header_size_too_small_or_zero) {
    auto image = default_builder().build();
    const auto h = locate_headers(image);
    put_u16(image, h.coff + 16, 64);
    CHECK(has_finding(parse_pe(image), "OPTIONAL_HEADER_TOO_SMALL"));
    put_u16(image, h.coff + 16, 0);
    const auto pe = parse_pe(image);
    CHECK(has_finding(pe, "OPTIONAL_HEADER_MISSING"));
    CHECK(!pe.is_pe);
    full_pipeline(image);
}

TEST_CASE(oversized_number_of_rva_and_sizes_is_clamped) {
    auto image = default_builder().build();
    const auto h = locate_headers(image);
    put_u32(image, h.optional + 108, 0xFFFFFFFF);
    const auto pe = parse_pe(image);
    REQUIRE(pe.optional.has_value());
    CHECK_EQ(pe.optional->data_directories.size(), std::size_t{16});
    CHECK(has_finding(pe, "TOO_MANY_DATA_DIRECTORIES"));
}

TEST_CASE(huge_section_count_is_bounded) {
    auto image = default_builder().build();
    const auto h = locate_headers(image);
    put_u16(image, h.coff + 2, 0xFFFF);
    const auto pe = parse_pe(image);
    CHECK(pe.sections.size() <= ParseLimits{}.max_sections);
    CHECK(has_finding(pe, "MANY_SECTIONS"));
    CHECK(has_finding(pe, "SECTION_LIMIT_REACHED") || has_finding(pe, "SECTION_TABLE_TRUNCATED"));
    CHECK(pe.findings.size() <= 501);  // Findings are capped.
    full_pipeline(image);
}

TEST_CASE(section_with_raw_data_beyond_eof) {
    auto image = default_builder().build();
    const auto h = locate_headers(image);
    put_u32(image, h.section_table + 16, 0x7FFFFFFF);  // SizeOfRawData of .text
    put_u32(image, h.section_table + 20, 0xFFFFFF00);  // PointerToRawData
    const auto pe = parse_pe(image);
    CHECK(has_finding(pe, "SECTION_RAW_DATA_OUT_OF_FILE"));
    CHECK_EQ(pe.sections[0].entropy_sample_size, 0ULL);
    full_pipeline(image);
}

TEST_CASE(overlapping_sections_are_reported) {
    auto image = default_builder().build();
    const auto h = locate_headers(image);
    // Make .data start inside .text, both virtually and in the file.
    put_u32(image, h.section_table + 40 + 12, 0x1000);
    put_u32(image, h.section_table + 40 + 20, 0x400);
    const auto pe = parse_pe(image);
    CHECK(has_finding(pe, "SECTION_VIRTUAL_OVERLAP"));
    CHECK(has_finding(pe, "SECTION_RAW_OVERLAP"));
}

TEST_CASE(bad_alignment_values) {
    auto image = default_builder().build();
    const auto h = locate_headers(image);
    put_u32(image, h.optional + 32, 0x1001);  // SectionAlignment
    put_u32(image, h.optional + 36, 0x300);   // FileAlignment
    const auto pe = parse_pe(image);
    CHECK(has_finding(pe, "FILE_ALIGNMENT_INVALID"));
    CHECK(has_finding(pe, "SECTION_ALIGNMENT_INVALID"));
    full_pipeline(image);
}

TEST_CASE(entry_point_outside_image) {
    auto image = default_builder().build();
    put_u32(image, locate_headers(image).optional + 16, 0x7FFFFFF0);
    CHECK(has_finding(parse_pe(image), "ENTRY_POINT_OUTSIDE_IMAGE"));
}

TEST_CASE(import_directory_pointing_outside_file) {
    auto image = default_builder().build();
    put_u32(image, data_directory_offset(image, 1), 0x00F00000);
    const auto pe = parse_pe(image);
    CHECK(has_finding(pe, "IMPORT_DIRECTORY_UNMAPPED"));
    CHECK(pe.imports.empty());
    full_pipeline(image);
}

TEST_CASE(unterminated_import_descriptors_and_thunks) {
    // Fill the whole .idata section with 0x41 so neither the descriptor table
    // nor the thunk arrays are terminated and every RVA is garbage.
    auto image = default_builder().build();
    const auto pe0 = parse_pe(image);
    const auto& idata = pe0.sections[3];
    std::fill(image.begin() + idata.pointer_to_raw_data,
              image.begin() + idata.pointer_to_raw_data + idata.size_of_raw_data, 0x41);
    const auto pe = parse_pe(image);
    CHECK(has_finding(pe, "IMPORT_DESCRIPTORS_TRUNCATED"));
    full_pipeline(image);
}

TEST_CASE(import_thunks_self_referencing_are_bounded) {
    // Point the lookup table at the descriptor table itself so the parser
    // reads descriptor words as thunks.
    auto image = default_builder().build();
    const auto pe0 = parse_pe(image);
    const auto idata = pe0.sections[3];
    put_u32(image, idata.pointer_to_raw_data, idata.virtual_address);
    full_pipeline(image);
    CHECK(parse_pe(image).imports.size() >= 1);
}

TEST_CASE(export_directory_with_absurd_counts) {
    auto b = default_builder();
    b.exports = ExportSpec{"x.dll", 1, {{"A", 0, ""}}};
    auto image = b.build();
    const auto pe0 = parse_pe(image);
    const auto edata_dir = pe0.optional->directory(DirectoryIndex::Export);
    const auto off = rva_to_offset(pe0, edata_dir.virtual_address, 40).value();
    put_u32(image, static_cast<std::size_t>(off) + 20, 0xFFFFFFFF);  // NumberOfFunctions
    put_u32(image, static_cast<std::size_t>(off) + 24, 0xFFFFFFFF);  // NumberOfNames
    const auto pe = parse_pe(image);
    REQUIRE(pe.exports.has_value());
    CHECK(has_finding(pe, "EXPORT_TABLE_TRUNCATED"));
    CHECK(pe.exports->functions.size() < 1000);
    full_pipeline(image);

    // Name ordinal pointing past the address table.
    auto image2 = b.build();
    const auto eot_rva = get_u32(image2, static_cast<std::size_t>(off) + 36);
    const auto eot_off = rva_to_offset(pe0, eot_rva, 2).value();
    put_u16(image2, static_cast<std::size_t>(eot_off), 0x7777);
    CHECK(has_finding(parse_pe(image2), "EXPORT_NAME_ORDINAL_INVALID"));
}

TEST_CASE(resource_directory_loop_is_detected) {
    auto b = default_builder();
    b.resources.push_back({10, "", 1, 1033, {1, 2, 3}});
    auto image = b.build();
    const auto pe0 = parse_pe(image);
    const auto rsrc = pe0.optional->directory(DirectoryIndex::Resource);
    const auto base = static_cast<std::size_t>(rva_to_offset(pe0, rsrc.virtual_address, 24).value());
    // Root entry -> subdirectory at offset 0 (the root itself).
    put_u32(image, base + 16 + 4, 0x80000000U);
    const auto pe = parse_pe(image);
    CHECK(has_finding(pe, "RESOURCE_LOOP"));
    full_pipeline(image);

    // A huge entry count must be bounded by the section size.
    auto image2 = b.build();
    put_u16(image2, base + 14, 0xFFFF);
    put_u16(image2, base + 12, 0xFFFF);
    const auto pe2 = parse_pe(image2);
    CHECK(has_finding(pe2, "RESOURCE_DIRECTORY_TRUNCATED"));
    full_pipeline(image2);
}

TEST_CASE(debug_entry_with_bogus_pointers) {
    auto image = default_builder().build();
    const auto pe0 = parse_pe(image);
    const auto dbg = pe0.optional->directory(DirectoryIndex::Debug);
    const auto off = static_cast<std::size_t>(rva_to_offset(pe0, dbg.virtual_address, 28).value());
    put_u32(image, off + 16, 0xFFFFFFFF);  // SizeOfData
    put_u32(image, off + 24, 0xFFFFFFF0);  // PointerToRawData
    const auto pe = parse_pe(image);
    REQUIRE(pe.debug.size() == 1);
    CHECK(!pe.debug[0].codeview.has_value());
    put_u32(image, data_directory_offset(image, 6) + 4, 0xFFFFFFFF);  // Directory size
    const auto pe2 = parse_pe(image);
    CHECK(pe2.debug.size() <= ParseLimits{}.max_debug_entries);
    CHECK(has_finding(pe2, "DEBUG_LIMIT_REACHED"));
    full_pipeline(image);
}

TEST_CASE(certificate_table_corruption) {
    auto b = default_builder();
    b.certificate = std::vector<std::uint8_t>(32, 0x30);
    auto image = b.build();
    const auto sec = data_directory_offset(image, 4);
    const auto cert_off = get_u32(image, sec);
    put_u32(image, cert_off, 0);  // dwLength = 0 would loop forever if unchecked.
    CHECK(has_finding(parse_pe(image), "CERTIFICATE_LENGTH_INVALID"));
    put_u32(image, sec + 4, 0x7FFFFFFF);
    CHECK(has_finding(parse_pe(image), "SECURITY_DIRECTORY_OUT_OF_FILE"));
    full_pipeline(image);
}

TEST_CASE(random_mutations_never_crash) {
    // Deterministic mutation fuzzing: corrupt bytes, words and lengths of a
    // feature-rich image. Run under ASan/UBSan to catch memory errors.
    const auto seed_image = rich_image();
    std::mt19937 rng(0xC0FFEE);
    std::uniform_int_distribution<std::size_t> pos(0, seed_image.size() - 1);
    std::uniform_int_distribution<int> byte(0, 255);
    std::uniform_int_distribution<int> mode(0, 3);
    const std::uint32_t interesting[] = {0, 1, 0x7FFFFFFF, 0x80000000, 0xFFFFFFFF, 0x1000, 0xFFFF};
    for (int iter = 0; iter < 3000; ++iter) {
        auto image = seed_image;
        const int mutations = 1 + iter % 8;
        for (int m = 0; m < mutations; ++m) {
            // Positions are drawn against the current size: an earlier
            // mutation may have truncated the image.
            const std::size_t p = pos(rng) % image.size();
            switch (mode(rng)) {
                case 0:
                    image[p] = static_cast<std::uint8_t>(byte(rng));
                    break;
                case 1:
                    if (p + 4 <= image.size())
                        put_u32(image, p, interesting[static_cast<std::size_t>(byte(rng)) % 7]);
                    break;
                case 2:
                    image.resize(std::max<std::size_t>(p, 64));
                    break;
                default:
                    // Target the header area, where most pointers live.
                    image[p % std::min<std::size_t>(0x400, image.size())] = static_cast<std::uint8_t>(byte(rng));
            }
        }
        full_pipeline(image);
    }
    CHECK(true);
}
