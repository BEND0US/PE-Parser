// SPDX-License-Identifier: MIT
//
// Generates small, well-formed synthetic PE images in memory. Used by the
// unit tests (as a known-good baseline to corrupt), by the fuzzer as a seed,
// and by the example generator. The generated code sections contain only
// placeholder bytes; nothing is ever executed.
#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace peparser::testing {

struct SectionSpec {
    std::string name;
    std::uint32_t characteristics = 0;
    std::vector<std::uint8_t> data;
    std::uint32_t virtual_size = 0;  ///< 0 means data.size() (at least 1).
};

struct ImportSpec {
    std::string dll;
    std::vector<std::string> functions;
    std::vector<std::uint16_t> ordinals;
};

struct ExportSymbol {
    std::string name;       ///< Empty: exported by ordinal only.
    std::uint32_t rva = 0;  ///< 0: start of the first section.
    std::string forwarder;  ///< Non-empty: forwarded export ("DLL.Func").
};

struct ExportSpec {
    std::string dll_name;
    std::uint32_t ordinal_base = 1;
    std::vector<ExportSymbol> symbols;
};

struct ResourceSpec {
    std::uint32_t type_id = 10;  ///< RT_RCDATA
    std::string name;            ///< Empty: numeric id `name_id`.
    std::uint32_t name_id = 1;
    std::uint16_t language = 1033;
    std::vector<std::uint8_t> data;
};

struct PeBuilder {
    bool pe32_plus = true;
    std::uint16_t machine = 0;  ///< 0: x86-64 for PE32+, i386 for PE32.
    std::optional<std::uint16_t> characteristics;
    std::uint32_t timestamp = 0x65A1B2C3;  ///< 2024-01-12.
    std::uint16_t subsystem = 3;           ///< Windows console.
    std::optional<std::uint16_t> dll_characteristics;
    std::vector<SectionSpec> sections;
    std::vector<ImportSpec> imports;
    std::optional<ExportSpec> exports;
    std::vector<ResourceSpec> resources;
    std::optional<std::string> pdb_path;
    std::vector<std::uint8_t> certificate;  ///< Payload of one WIN_CERTIFICATE.
    std::vector<std::uint8_t> overlay;
    std::optional<std::uint32_t> entry_point;
    bool is_dll = false;
    bool fix_checksum = false;

    [[nodiscard]] std::vector<std::uint8_t> build() const;
};

/// A minimal but complete 64-bit console executable with .text, .data,
/// imports and debug information.
[[nodiscard]] PeBuilder default_builder(bool pe32_plus = true);

// --- Helpers for corrupting images in tests ----------------------------------------

struct HeaderOffsets {
    std::size_t e_lfanew;
    std::size_t coff;
    std::size_t optional;
    std::size_t section_table;
};

[[nodiscard]] HeaderOffsets locate_headers(const std::vector<std::uint8_t>& image);

void put_u16(std::vector<std::uint8_t>& buf, std::size_t offset, std::uint16_t value);
void put_u32(std::vector<std::uint8_t>& buf, std::size_t offset, std::uint32_t value);
void put_u64(std::vector<std::uint8_t>& buf, std::size_t offset, std::uint64_t value);
[[nodiscard]] std::uint32_t get_u32(const std::vector<std::uint8_t>& buf, std::size_t offset);

/// Offset of data directory `index` in the optional header.
[[nodiscard]] std::size_t data_directory_offset(const std::vector<std::uint8_t>& image, std::size_t index);

}  // namespace peparser::testing
