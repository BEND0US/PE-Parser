// SPDX-License-Identifier: MIT
//
// Read-only PE/COFF image parser.
//
// The parser treats its input as hostile: it never throws on malformed data
// (only std::bad_alloc can escape), every offset is bounds-checked, every
// table is capped, and recursive structures are protected against loops.
// Specification deviations are recorded as Finding entries instead of
// aborting, so that as much of a damaged file as possible is still reported.
#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>

#include "peparser/binary.hpp"
#include "peparser/pe_types.hpp"

namespace peparser {

/// Hard limits that bound memory use and running time on crafted input.
struct ParseLimits {
    std::size_t max_sections = 1024;
    std::size_t max_import_modules = 4096;
    std::size_t max_imports_per_module = 16384;
    std::size_t max_total_imports = 200000;
    std::size_t max_exports = 200000;
    std::size_t max_resources = 20000;
    std::size_t max_debug_entries = 64;
    std::size_t max_certificates = 32;
    std::size_t max_name_length = 1024;
};

[[nodiscard]] PeFile parse_pe(Bytes data, const ParseLimits& limits = {});

/// A file range backing an RVA: `offset` is where the RVA starts in the file
/// and `available` how many contiguous bytes from there belong to the same
/// region (section raw data or headers) and exist in the file.
struct RvaMapping {
    std::uint64_t offset = 0;
    std::uint64_t available = 0;
};

/// Maps an RVA to a file offset using the section table. Returns nullopt for
/// RVAs not backed by file data (e.g. zero-filled .bss tails).
[[nodiscard]] std::optional<RvaMapping> map_rva(const PeFile& pe, std::uint32_t rva);

/// Like map_rva, but additionally requires `length` contiguous bytes.
[[nodiscard]] std::optional<std::uint64_t> rva_to_offset(const PeFile& pe, std::uint32_t rva, std::uint64_t length);

/// Computes the PE image checksum (the algorithm used by CheckSumMappedFile)
/// for a file whose CheckSum field lies at `checksum_offset`.
[[nodiscard]] std::uint32_t compute_pe_checksum(Bytes data, std::uint64_t checksum_offset) noexcept;

}  // namespace peparser
