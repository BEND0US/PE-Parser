// SPDX-License-Identifier: MIT
#include "peparser/pe_parser.hpp"

#include <algorithm>
#include <array>
#include <cstdio>
#include <set>
#include <string>
#include <utility>

#include "peparser/entropy.hpp"
#include "peparser/text.hpp"

namespace peparser {

// --- Public helpers -------------------------------------------------------------

std::optional<RvaMapping> map_rva(const PeFile& pe, std::uint32_t rva) {
    for (const auto& s : pe.sections) {
        const std::uint64_t va = s.virtual_address;
        const std::uint64_t mapped = s.virtual_size != 0 ? s.virtual_size : s.size_of_raw_data;
        if (rva < va || rva - va >= mapped) {
            continue;
        }
        const std::uint64_t delta = rva - va;
        // Only the part of the section backed by raw data exists in the file;
        // the remainder is zero-filled by the loader.
        const std::uint64_t backed = std::min<std::uint64_t>(mapped, s.size_of_raw_data);
        if (delta >= backed) {
            return std::nullopt;
        }
        const std::uint64_t offset = static_cast<std::uint64_t>(s.pointer_to_raw_data) + delta;
        if (offset >= pe.file_size) {
            return std::nullopt;
        }
        return RvaMapping{offset, std::min(backed - delta, pe.file_size - offset)};
    }
    // RVAs below SizeOfHeaders map 1:1 onto the file headers.
    const std::uint64_t headers = std::min<std::uint64_t>(pe.optional ? pe.optional->size_of_headers : 0, pe.file_size);
    if (rva < headers) {
        return RvaMapping{rva, headers - rva};
    }
    return std::nullopt;
}

std::optional<std::uint64_t> rva_to_offset(const PeFile& pe, std::uint32_t rva, std::uint64_t length) {
    const auto m = map_rva(pe, rva);
    if (!m || m->available < length) {
        return std::nullopt;
    }
    return m->offset;
}

std::uint32_t compute_pe_checksum(Bytes data, std::uint64_t checksum_offset) noexcept {
    auto byte_at = [&](std::size_t i) -> std::uint32_t {
        if (i >= data.size()) {
            return 0;
        }
        // The CheckSum field itself is treated as zero.
        if (i >= checksum_offset && i - checksum_offset < 4) {
            return 0;
        }
        return data[i];
    };
    std::uint64_t sum = 0;
    for (std::size_t i = 0; i < data.size(); i += 2) {
        sum += byte_at(i) | (byte_at(i + 1) << 8U);
        sum = (sum & 0xFFFFU) + (sum >> 16U);
    }
    sum = (sum & 0xFFFFU) + (sum >> 16U);
    return static_cast<std::uint32_t>(sum + data.size());
}

// --- Parser ---------------------------------------------------------------------

namespace {

constexpr std::size_t kMaxFindings = 500;
constexpr std::uint32_t kImportDescriptorSize = 20;
constexpr std::uint32_t kExportDirectorySize = 40;
constexpr std::uint32_t kDebugEntrySize = 28;

std::string format_guid(Bytes g) {
    // GUID layout: Data1 (LE u32), Data2 (LE u16), Data3 (LE u16), Data4[8].
    std::array<char, 40> buf{};
    std::snprintf(buf.data(), buf.size(), "%08X-%04X-%04X-%02X%02X-%02X%02X%02X%02X%02X%02X",
                  static_cast<unsigned>(read_le<std::uint32_t>(g, 0).value_or(0)),
                  static_cast<unsigned>(read_le<std::uint16_t>(g, 4).value_or(0)),
                  static_cast<unsigned>(read_le<std::uint16_t>(g, 6).value_or(0)), g[8], g[9], g[10], g[11], g[12],
                  g[13], g[14], g[15]);
    return buf.data();
}

class Parser {
public:
    Parser(Bytes data, const ParseLimits& limits) : data_(data), limits_(limits) { pe_.file_size = data.size(); }

    PeFile run() {
        if (parse_dos_header() && parse_nt_headers()) {
            pe_.is_pe = pe_.optional.has_value();
            check_sections();
            if (pe_.optional) {
                check_optional_header();
                parse_exports();
                parse_imports();
                parse_resources();
                parse_debug();
                parse_security();
                compute_checksum();
            }
            compute_overlay();
        }
        return std::move(pe_);
    }

private:
    void add(std::string id, Severity severity, std::string title, std::string description) {
        if (pe_.findings.size() == kMaxFindings) {
            pe_.findings.push_back({"FINDING_LIMIT_REACHED", Severity::Medium, FindingCategory::Structure,
                                    "Too many structural findings",
                                    "More than " + std::to_string(kMaxFindings) +
                                        " structural problems were found; further findings were suppressed. "
                                        "Files this damaged are usually corrupted or deliberately malformed."});
        }
        if (pe_.findings.size() > kMaxFindings) {
            return;
        }
        pe_.findings.push_back(
            {std::move(id), severity, FindingCategory::Structure, std::move(title), std::move(description)});
    }

    // Reads a NUL-terminated string at an RVA, bounded by the mapped region and
    // max_name_length. Returns nullopt when the RVA is not backed by file data.
    std::optional<std::string> cstring_at_rva(std::uint32_t rva) const {
        const auto m = map_rva(pe_, rva);
        if (!m) {
            return std::nullopt;
        }
        return cstring_at_offset(m->offset, m->available);
    }

    std::string cstring_at_offset(std::uint64_t offset, std::uint64_t available) const {
        const std::uint64_t limit = std::min<std::uint64_t>(available, limits_.max_name_length);
        std::string out;
        for (std::uint64_t i = 0; i < limit && offset + i < data_.size(); ++i) {
            const auto c = data_[static_cast<std::size_t>(offset + i)];
            if (c == 0) {
                break;
            }
            out.push_back(static_cast<char>(c));
        }
        return out;
    }

    static std::string section_label(std::size_t index, const Section& s) {
        return "section #" + std::to_string(index + 1) + " (\"" + escape_display(s.name) + "\")";
    }

    // --- Headers -------------------------------------------------------------------

    bool parse_dos_header() {
        if (data_.size() < kDosHeaderSize) {
            if (data_.size() >= 2 && read_le<std::uint16_t>(data_, 0) == kDosMagic) {
                add("DOS_HEADER_TRUNCATED", Severity::High, "Truncated DOS header",
                    "The file starts with 'MZ' but is only " + std::to_string(data_.size()) +
                        " bytes long; a DOS header needs 64 bytes.");
            }
            return false;
        }
        FieldReader r(data_, 0);
        auto& d = pe_.dos;
        d.e_magic = r.get<std::uint16_t>();
        d.e_cblp = r.get<std::uint16_t>();
        d.e_cp = r.get<std::uint16_t>();
        d.e_crlc = r.get<std::uint16_t>();
        d.e_cparhdr = r.get<std::uint16_t>();
        d.e_minalloc = r.get<std::uint16_t>();
        d.e_maxalloc = r.get<std::uint16_t>();
        d.e_ss = r.get<std::uint16_t>();
        d.e_sp = r.get<std::uint16_t>();
        d.e_csum = r.get<std::uint16_t>();
        d.e_ip = r.get<std::uint16_t>();
        d.e_cs = r.get<std::uint16_t>();
        d.e_lfarlc = r.get<std::uint16_t>();
        d.e_ovno = r.get<std::uint16_t>();
        r.skip(8);  // e_res[4]
        d.e_oemid = r.get<std::uint16_t>();
        d.e_oeminfo = r.get<std::uint16_t>();
        r.skip(20);  // e_res2[10]
        d.e_lfanew = r.get<std::uint32_t>();

        if (d.e_magic != kDosMagic) {
            return false;
        }
        pe_.has_dos_header = true;
        return true;
    }

    bool parse_nt_headers() {
        const std::uint32_t lfanew = pe_.dos.e_lfanew;
        if (!range_in_bounds(data_.size(), lfanew, 4)) {
            add("E_LFANEW_OUT_OF_BOUNDS", Severity::High, "PE header offset points outside the file",
                "e_lfanew is " + hex(lfanew) + " but the file is only " + std::to_string(data_.size()) +
                    " bytes long. The file is truncated or is a plain DOS executable with garbage in e_lfanew.");
            return false;
        }
        if (read_le<std::uint32_t>(data_, lfanew) != kPeSignature) {
            add("PE_SIGNATURE_MISSING", Severity::Info, "No PE signature",
                "The file has an MZ header but no 'PE\\0\\0' signature at e_lfanew (" + hex(lfanew) +
                    "). It is likely a 16-bit DOS program (or NE/LE executable), not a Windows PE image.");
            return false;
        }
        pe_.has_pe_signature = true;
        if (lfanew < kDosHeaderSize) {
            add("E_LFANEW_OVERLAPS_DOS_HEADER", Severity::Medium, "PE header overlaps the DOS header",
                "e_lfanew (" + hex(lfanew) +
                    ") is inside the 64-byte DOS header. Windows accepts this, but compilers never produce it; "
                    "it is typical of hand-crafted or size-optimised files.");
        } else if (lfanew % 4 != 0) {
            add("E_LFANEW_UNALIGNED", Severity::Low, "PE header is not 4-byte aligned",
                "e_lfanew (" + hex(lfanew) + ") is not a multiple of 4, which linkers always ensure.");
        }

        const std::uint64_t coff_offset = std::uint64_t{lfanew} + 4;
        if (!range_in_bounds(data_.size(), coff_offset, kCoffHeaderSize)) {
            add("COFF_HEADER_TRUNCATED", Severity::High, "Truncated COFF header",
                "The file ends before the 20-byte COFF file header is complete.");
            return false;
        }
        FieldReader r(data_, coff_offset);
        auto& c = pe_.coff;
        c.machine = r.get<std::uint16_t>();
        c.number_of_sections = r.get<std::uint16_t>();
        c.time_date_stamp = r.get<std::uint32_t>();
        c.pointer_to_symbol_table = r.get<std::uint32_t>();
        c.number_of_symbols = r.get<std::uint32_t>();
        c.size_of_optional_header = r.get<std::uint16_t>();
        c.characteristics = r.get<std::uint16_t>();

        check_coff_header();
        const std::uint64_t optional_offset = coff_offset + kCoffHeaderSize;
        parse_optional_header(optional_offset);
        parse_section_table(optional_offset + c.size_of_optional_header);
        return true;
    }

    void check_coff_header() {
        const auto& c = pe_.coff;
        if (machine_name(c.machine).rfind("Unrecognized", 0) == 0) {
            add("UNKNOWN_MACHINE", Severity::Low, "Unrecognized machine type",
                "The COFF Machine field (" + hex(c.machine, 4) +
                    ") does not match any architecture defined in the PE specification.");
        }
        if ((c.characteristics & coff::kExecutableImage) == 0) {
            add("NOT_EXECUTABLE_IMAGE", Severity::Medium, "IMAGE_FILE_EXECUTABLE_IMAGE flag not set",
                "Linkers set this flag on every valid image. Without it Windows refuses to load the file; it "
                "may be an object file or a damaged image.");
        }
        if (c.pointer_to_symbol_table != 0 || c.number_of_symbols != 0) {
            add("COFF_SYMBOL_TABLE_PRESENT", Severity::Info, "Deprecated COFF symbol table referenced",
                "PointerToSymbolTable/NumberOfSymbols are non-zero. Images normally do not carry COFF debug "
                "symbols, but MinGW/GCC toolchains often leave them in place; this is usually benign.");
        }
    }

    void parse_optional_header(std::uint64_t offset) {
        const std::uint16_t declared = pe_.coff.size_of_optional_header;
        if (declared == 0) {
            add("OPTIONAL_HEADER_MISSING", Severity::High, "No optional header",
                "SizeOfOptionalHeader is 0. Images require an optional header; this is likely an object file.");
            return;
        }
        const auto magic = read_le<std::uint16_t>(data_, offset);
        if (!magic) {
            add("OPTIONAL_HEADER_TRUNCATED", Severity::High, "Truncated optional header",
                "The file ends before the optional header begins.");
            return;
        }
        if (*magic != kPe32Magic && *magic != kPe32PlusMagic) {
            add("OPTIONAL_HEADER_BAD_MAGIC", Severity::High, "Unsupported optional header magic",
                "Optional header magic is " + hex(*magic, 4) +
                    "; only 0x010B (PE32) and 0x020B (PE32+) images are supported.");
            return;
        }
        const bool plus = *magic == kPe32PlusMagic;
        const std::uint64_t fixed = plus ? 112 : 96;
        if (declared < fixed) {
            add("OPTIONAL_HEADER_TOO_SMALL", Severity::High, "Optional header smaller than required",
                "SizeOfOptionalHeader is " + std::to_string(declared) + " but a " + (plus ? "PE32+" : "PE32") +
                    " optional header needs at least " + std::to_string(fixed) + " bytes.");
            return;
        }
        if (!range_in_bounds(data_.size(), offset, fixed)) {
            add("OPTIONAL_HEADER_TRUNCATED", Severity::High, "Truncated optional header",
                "The file ends inside the fixed part of the optional header.");
            return;
        }

        OptionalHeader oh;
        FieldReader r(data_, offset);
        oh.magic = r.get<std::uint16_t>();
        oh.major_linker_version = r.get<std::uint8_t>();
        oh.minor_linker_version = r.get<std::uint8_t>();
        oh.size_of_code = r.get<std::uint32_t>();
        oh.size_of_initialized_data = r.get<std::uint32_t>();
        oh.size_of_uninitialized_data = r.get<std::uint32_t>();
        oh.address_of_entry_point = r.get<std::uint32_t>();
        oh.base_of_code = r.get<std::uint32_t>();
        if (plus) {
            oh.image_base = r.get<std::uint64_t>();
        } else {
            oh.base_of_data = r.get<std::uint32_t>();
            oh.image_base = r.get<std::uint32_t>();
        }
        oh.section_alignment = r.get<std::uint32_t>();
        oh.file_alignment = r.get<std::uint32_t>();
        oh.major_os_version = r.get<std::uint16_t>();
        oh.minor_os_version = r.get<std::uint16_t>();
        oh.major_image_version = r.get<std::uint16_t>();
        oh.minor_image_version = r.get<std::uint16_t>();
        oh.major_subsystem_version = r.get<std::uint16_t>();
        oh.minor_subsystem_version = r.get<std::uint16_t>();
        oh.win32_version_value = r.get<std::uint32_t>();
        oh.size_of_image = r.get<std::uint32_t>();
        oh.size_of_headers = r.get<std::uint32_t>();
        oh.checksum = r.get<std::uint32_t>();
        oh.subsystem = r.get<std::uint16_t>();
        oh.dll_characteristics = r.get<std::uint16_t>();
        if (plus) {
            oh.size_of_stack_reserve = r.get<std::uint64_t>();
            oh.size_of_stack_commit = r.get<std::uint64_t>();
            oh.size_of_heap_reserve = r.get<std::uint64_t>();
            oh.size_of_heap_commit = r.get<std::uint64_t>();
        } else {
            oh.size_of_stack_reserve = r.get<std::uint32_t>();
            oh.size_of_stack_commit = r.get<std::uint32_t>();
            oh.size_of_heap_reserve = r.get<std::uint32_t>();
            oh.size_of_heap_commit = r.get<std::uint32_t>();
        }
        oh.loader_flags = r.get<std::uint32_t>();
        oh.number_of_rva_and_sizes = r.get<std::uint32_t>();

        std::uint64_t count = oh.number_of_rva_and_sizes;
        if (count > kNumberOfDirectoryEntries) {
            add("TOO_MANY_DATA_DIRECTORIES", Severity::Low, "NumberOfRvaAndSizes exceeds 16",
                "NumberOfRvaAndSizes is " + std::to_string(count) +
                    "; only 16 directories are defined and the extra entries are ignored.");
            count = kNumberOfDirectoryEntries;
        }
        const std::uint64_t room = (declared - fixed) / 8;
        if (count > room) {
            add("DATA_DIRECTORIES_EXCEED_OPTIONAL_HEADER", Severity::Medium,
                "Data directories do not fit in the optional header",
                "NumberOfRvaAndSizes declares " + std::to_string(count) +
                    " directories but SizeOfOptionalHeader leaves room for only " + std::to_string(room) + ".");
            count = room;
        }
        if (declared > fixed + kNumberOfDirectoryEntries * 8) {
            add("OPTIONAL_HEADER_OVERSIZED", Severity::Info, "Optional header larger than usual",
                "SizeOfOptionalHeader is " + std::to_string(declared) +
                    " bytes, more than the standard size. The extra bytes are unused by the loader and can hide "
                    "data between the headers and the section table.");
        }
        const std::uint64_t dir_offset = offset + fixed;
        for (std::uint64_t i = 0; i < count; ++i) {
            const auto va = read_le<std::uint32_t>(data_, dir_offset + i * 8);
            const auto size = read_le<std::uint32_t>(data_, dir_offset + i * 8 + 4);
            if (!va || !size) {
                add("DATA_DIRECTORIES_TRUNCATED", Severity::Medium, "Truncated data directory table",
                    "The file ends after " + std::to_string(i) + " of " + std::to_string(count) + " data directories.");
                break;
            }
            oh.data_directories.push_back({*va, *size});
        }
        checksum_offset_ = offset + 64;
        pe_.optional = std::move(oh);
    }

    /// Resolves "/<decimal offset>" names via the COFF string table, which
    /// MinGW and Go use for section names longer than eight characters.
    std::string resolve_long_name(const std::string& raw) const {
        const auto& c = pe_.coff;
        if (raw.size() < 2 || raw[0] != '/' || c.pointer_to_symbol_table == 0) {
            return raw;
        }
        std::uint64_t offset = 0;
        for (std::size_t i = 1; i < raw.size(); ++i) {
            if (raw[i] < '0' || raw[i] > '9') {
                return raw;
            }
            offset = offset * 10 + static_cast<std::uint64_t>(raw[i] - '0');
        }
        const std::uint64_t table = std::uint64_t{c.pointer_to_symbol_table} + std::uint64_t{c.number_of_symbols} * 18;
        const auto table_size = read_le<std::uint32_t>(data_, table);
        if (!table_size || offset < 4 || offset >= *table_size || !range_in_bounds(data_.size(), table + offset, 1)) {
            return raw;
        }
        std::string name = cstring_at_offset(
            table + offset, std::min<std::uint64_t>(*table_size - offset, data_.size() - table - offset));
        return name.empty() ? raw : name;
    }

    void parse_section_table(std::uint64_t offset) {
        const std::size_t declared = pe_.coff.number_of_sections;
        section_table_end_ = offset + declared * kSectionHeaderSize;
        if (declared == 0) {
            add("NO_SECTIONS", Severity::Medium, "Image has no sections",
                "NumberOfSections is 0. Windows can load such images when everything lives in the headers, but "
                "this is only seen in hand-crafted files.");
            return;
        }
        if (declared > 96) {
            add("MANY_SECTIONS", Severity::Low, "Unusually many sections",
                std::to_string(declared) +
                    " sections declared. Older Windows versions refuse more than 96; normal toolchains emit far "
                    "fewer.");
        }
        std::size_t to_read = declared;
        if (to_read > limits_.max_sections) {
            add("SECTION_LIMIT_REACHED", Severity::Medium, "Section limit reached",
                "Only the first " + std::to_string(limits_.max_sections) + " of " + std::to_string(declared) +
                    " sections were analysed.");
            to_read = limits_.max_sections;
        }
        for (std::size_t i = 0; i < to_read; ++i) {
            const std::uint64_t h = offset + i * kSectionHeaderSize;
            if (!range_in_bounds(data_.size(), h, kSectionHeaderSize)) {
                add("SECTION_TABLE_TRUNCATED", Severity::High, "Truncated section table",
                    "The file ends after " + std::to_string(i) + " of " + std::to_string(declared) +
                        " section headers.");
                break;
            }
            Section s;
            for (std::size_t k = 0; k < 8; ++k) {
                const auto c = data_[static_cast<std::size_t>(h + k)];
                if (c == 0) {
                    break;
                }
                s.raw_name.push_back(static_cast<char>(c));
            }
            s.name = resolve_long_name(s.raw_name);
            FieldReader r(data_, h + 8);
            s.virtual_size = r.get<std::uint32_t>();
            s.virtual_address = r.get<std::uint32_t>();
            s.size_of_raw_data = r.get<std::uint32_t>();
            s.pointer_to_raw_data = r.get<std::uint32_t>();
            s.pointer_to_relocations = r.get<std::uint32_t>();
            s.pointer_to_linenumbers = r.get<std::uint32_t>();
            s.number_of_relocations = r.get<std::uint16_t>();
            s.number_of_linenumbers = r.get<std::uint16_t>();
            s.characteristics = r.get<std::uint32_t>();

            if (s.pointer_to_raw_data < data_.size() && s.size_of_raw_data > 0) {
                const std::uint64_t available =
                    std::min<std::uint64_t>(s.size_of_raw_data, data_.size() - s.pointer_to_raw_data);
                const Bytes raw = data_.subspan(s.pointer_to_raw_data, static_cast<std::size_t>(available));
                s.entropy = shannon_entropy(raw);
                s.entropy_sample_size = available;
            }
            pe_.sections.push_back(std::move(s));
        }
    }

    // --- Consistency checks ------------------------------------------------------------

    void check_optional_header() {
        const auto& oh = *pe_.optional;
        const std::uint32_t fa = oh.file_alignment;
        const std::uint32_t sa = oh.section_alignment;
        const bool fa_ok = is_power_of_two(fa) && fa >= 512 && fa <= 65536;
        const bool small_pages = sa < 4096;
        if (small_pages ? (fa != sa || !is_power_of_two(fa)) : !fa_ok) {
            add("FILE_ALIGNMENT_INVALID", Severity::Medium, "Invalid FileAlignment",
                "FileAlignment is " + hex(fa) +
                    ". The specification requires a power of two between 512 and 64K (or equal to "
                    "SectionAlignment when that is smaller than the page size).");
        }
        if (!is_power_of_two(sa) || sa < fa) {
            add("SECTION_ALIGNMENT_INVALID", Severity::Medium, "Invalid SectionAlignment",
                "SectionAlignment is " + hex(sa) + "; it must be a power of two not smaller than FileAlignment (" +
                    hex(fa) + ").");
        }
        if (is_power_of_two(sa) && oh.size_of_image % sa != 0) {
            add("SIZE_OF_IMAGE_UNALIGNED", Severity::Low, "SizeOfImage is not section-aligned",
                "SizeOfImage (" + hex(oh.size_of_image) + ") is not a multiple of SectionAlignment (" + hex(sa) + ").");
        }
        if (is_power_of_two(fa) && oh.size_of_headers % fa != 0) {
            add("SIZE_OF_HEADERS_UNALIGNED", Severity::Low, "SizeOfHeaders is not file-aligned",
                "SizeOfHeaders (" + hex(oh.size_of_headers) + ") is not a multiple of FileAlignment (" + hex(fa) +
                    ").");
        }
        if (oh.size_of_headers > data_.size()) {
            add("SIZE_OF_HEADERS_EXCEEDS_FILE", Severity::Medium, "SizeOfHeaders larger than the file",
                "SizeOfHeaders (" + hex(oh.size_of_headers) + ") exceeds the file size (" +
                    std::to_string(data_.size()) + " bytes); the file is probably truncated.");
        }
        if (!pe_.sections.empty() && section_table_end_ > oh.size_of_headers) {
            add("SECTION_TABLE_OUTSIDE_HEADERS", Severity::Medium, "Section table extends beyond SizeOfHeaders",
                "The section table ends at offset " + hex(section_table_end_) + " but SizeOfHeaders is " +
                    hex(oh.size_of_headers) + ", so the loader would not map all section headers.");
        }
        if (oh.image_base % 0x10000 != 0) {
            add("IMAGE_BASE_UNALIGNED", Severity::Low, "ImageBase is not 64K-aligned",
                "ImageBase " + hex(oh.image_base) + " is not a multiple of 64K as required by the specification.");
        }
        if (oh.address_of_entry_point == 0 && !pe_.is_dll()) {
            add("ENTRY_POINT_ZERO", Severity::Medium, "Executable without entry point",
                "AddressOfEntryPoint is 0 in an image that is not a DLL. Execution would start at the image "
                "headers, which is only seen in damaged or hand-crafted files.");
        } else if (oh.address_of_entry_point != 0 && oh.address_of_entry_point >= oh.size_of_image) {
            add("ENTRY_POINT_OUTSIDE_IMAGE", Severity::High, "Entry point outside the image",
                "AddressOfEntryPoint (" + hex(oh.address_of_entry_point) + ") is beyond SizeOfImage (" +
                    hex(oh.size_of_image) + ").");
        }
        if (oh.win32_version_value != 0) {
            add("WIN32_VERSION_VALUE_NONZERO", Severity::Low, "Reserved Win32VersionValue is set",
                "Win32VersionValue must be zero. A non-zero value overrides the OS version reported to the "
                "process and is occasionally abused; legitimate toolchains leave it at zero.");
        }
        if (oh.loader_flags != 0) {
            add("LOADER_FLAGS_NONZERO", Severity::Info, "Reserved LoaderFlags is set",
                "LoaderFlags must be zero according to the specification; the loader ignores it.");
        }
        const auto reserved = oh.directory(DirectoryIndex::Reserved);
        if (reserved.virtual_address != 0 || reserved.size != 0) {
            add("RESERVED_DIRECTORY_USED", Severity::Low, "Reserved data directory is not empty",
                "Data directory 15 is reserved and must be zero.");
        }
        for (std::size_t i = 0; i < oh.data_directories.size(); ++i) {
            const auto& dir = oh.data_directories[i];
            if (dir.virtual_address == 0 || i == static_cast<std::size_t>(DirectoryIndex::Security)) {
                continue;  // The security directory holds a file offset, checked separately.
            }
            const std::uint64_t end = std::uint64_t{dir.virtual_address} + dir.size;
            if (end > oh.size_of_image) {
                add("DATA_DIRECTORY_OUT_OF_IMAGE", Severity::Medium,
                    std::string(directory_name(i)) + " directory lies outside the image",
                    "The " + std::string(directory_name(i)) + " directory spans " + hex(dir.virtual_address) + "-" +
                        hex(end) + " but SizeOfImage is " + hex(oh.size_of_image) + ".");
            }
        }
    }

    void check_sections() {
        const auto& secs = pe_.sections;
        const std::uint32_t fa = pe_.optional ? pe_.optional->file_alignment : 0;
        const std::uint32_t sa = pe_.optional ? pe_.optional->section_alignment : 0;
        const std::uint32_t image_size = pe_.optional ? pe_.optional->size_of_image : 0;

        for (std::size_t i = 0; i < secs.size(); ++i) {
            const auto& s = secs[i];
            const auto label = section_label(i, s);
            const std::uint64_t raw_end = std::uint64_t{s.pointer_to_raw_data} + s.size_of_raw_data;
            if (s.size_of_raw_data > 0 && raw_end > data_.size()) {
                add("SECTION_RAW_DATA_OUT_OF_FILE", Severity::Medium, "Section data extends past end of file",
                    "The raw data of " + label + " spans " + hex(s.pointer_to_raw_data) + "-" + hex(raw_end) +
                        " but the file is only " + std::to_string(data_.size()) +
                        " bytes long. The file is truncated or the header was tampered with.");
            }
            if (s.size_of_raw_data > 0 && is_power_of_two(fa) && s.pointer_to_raw_data % fa != 0) {
                add("SECTION_RAW_POINTER_UNALIGNED", Severity::Low, "Section raw data is not file-aligned",
                    "PointerToRawData of " + label + " (" + hex(s.pointer_to_raw_data) +
                        ") is not a multiple of FileAlignment (" + hex(fa) + ").");
            }
            if (is_power_of_two(sa) && s.virtual_address % sa != 0) {
                add("SECTION_VA_UNALIGNED", Severity::Medium, "Section address is not section-aligned",
                    "VirtualAddress of " + label + " (" + hex(s.virtual_address) +
                        ") is not a multiple of SectionAlignment (" + hex(sa) + ").");
            }
            const std::uint64_t vsize = std::max(s.virtual_size, s.size_of_raw_data);
            const std::uint64_t vend = std::uint64_t{s.virtual_address} + vsize;
            if (pe_.optional && vend > image_size) {
                add("SECTION_EXCEEDS_SIZE_OF_IMAGE", Severity::Medium, "Section extends beyond SizeOfImage",
                    label + " ends at RVA " + hex(vend) + " but SizeOfImage is " + hex(image_size) + ".");
            }
            if (s.virtual_size == 0 && s.size_of_raw_data == 0) {
                add("SECTION_EMPTY", Severity::Info, "Empty section", label + " has neither virtual nor raw size.");
            }
            if (i > 0) {
                const auto& prev = secs[i - 1];
                const std::uint64_t prev_size = prev.virtual_size != 0 ? prev.virtual_size : prev.size_of_raw_data;
                const std::uint64_t prev_end = std::uint64_t{prev.virtual_address} + prev_size;
                if (s.virtual_address < prev_end) {
                    add("SECTION_VIRTUAL_OVERLAP", Severity::Medium, "Sections overlap or are out of order",
                        label + " starts at RVA " + hex(s.virtual_address) +
                            ", before the end of the previous "
                            "section (" +
                            hex(prev_end) + "). Sections must be ascending and non-overlapping in memory.");
                }
            }
            for (std::size_t j = i + 1; j < secs.size(); ++j) {
                const auto& o = secs[j];
                if (s.size_of_raw_data == 0 || o.size_of_raw_data == 0) {
                    continue;
                }
                const std::uint64_t o_end = std::uint64_t{o.pointer_to_raw_data} + o.size_of_raw_data;
                if (s.pointer_to_raw_data < o_end && o.pointer_to_raw_data < raw_end) {
                    add("SECTION_RAW_OVERLAP", Severity::Low, "Section raw data overlaps",
                        "The file data of " + label + " overlaps that of " + section_label(j, o) +
                            ". The same bytes are mapped twice, a technique used to confuse analysis tools.");
                }
            }
        }
    }

    // --- Directories ---------------------------------------------------------------

    void parse_imports() {
        const auto dir = pe_.optional->directory(DirectoryIndex::Import);
        if (dir.virtual_address == 0) {
            return;
        }
        const auto table = map_rva(pe_, dir.virtual_address);
        if (!table) {
            add("IMPORT_DIRECTORY_UNMAPPED", Severity::Medium, "Import directory not backed by file data",
                "The import directory RVA " + hex(dir.virtual_address) + " does not map to file data.");
            return;
        }
        const bool plus = pe_.is_pe32_plus();
        const std::uint64_t thunk_size = plus ? 8 : 4;
        const std::uint64_t ordinal_flag = plus ? (1ULL << 63U) : (1ULL << 31U);
        std::size_t total = 0;
        bool terminated = false;

        for (std::size_t i = 0; i < limits_.max_import_modules; ++i) {
            const std::uint64_t rel = std::uint64_t{i} * kImportDescriptorSize;
            if (rel + kImportDescriptorSize > table->available) {
                add("IMPORT_DESCRIPTORS_TRUNCATED", Severity::Medium, "Import descriptor table is truncated",
                    "The import descriptor table runs past the end of its section after " + std::to_string(i) +
                        " entries without a terminating null descriptor.");
                terminated = true;
                break;
            }
            FieldReader r(data_, table->offset + rel);
            ImportedModule mod;
            mod.original_first_thunk = r.get<std::uint32_t>();
            mod.time_date_stamp = r.get<std::uint32_t>();
            r.skip(4);  // ForwarderChain
            const auto name_rva = r.get<std::uint32_t>();
            mod.first_thunk = r.get<std::uint32_t>();
            if (mod.original_first_thunk == 0 && mod.time_date_stamp == 0 && name_rva == 0 && mod.first_thunk == 0) {
                terminated = true;
                break;
            }
            if (auto name = cstring_at_rva(name_rva)) {
                mod.dll_name = std::move(*name);
            } else {
                add("IMPORT_NAME_UNMAPPED", Severity::Low, "Imported DLL name unreadable",
                    "Import descriptor #" + std::to_string(i + 1) + " has a name RVA (" + hex(name_rva) +
                        ") that does not map to file data.");
                mod.dll_name = "<unreadable>";
            }

            const std::uint32_t thunk_rva = mod.original_first_thunk != 0 ? mod.original_first_thunk : mod.first_thunk;
            const auto thunks = map_rva(pe_, thunk_rva);
            if (thunk_rva == 0 || !thunks) {
                add("IMPORT_THUNKS_UNMAPPED", Severity::Medium, "Import lookup table unreadable",
                    "The lookup table of '" + escape_display(mod.dll_name) + "' (RVA " + hex(thunk_rva) +
                        ") does not map to file data.");
                pe_.imports.push_back(std::move(mod));
                continue;
            }
            for (std::uint64_t j = 0;; ++j) {
                if (j >= limits_.max_imports_per_module || total >= limits_.max_total_imports) {
                    add("IMPORT_LIMIT_REACHED", Severity::Medium, "Import limit reached",
                        "Import parsing stopped at '" + escape_display(mod.dll_name) +
                            "' after reaching the configured limit; remaining imports were not listed.");
                    break;
                }
                if ((j + 1) * thunk_size > thunks->available) {
                    add("IMPORT_THUNKS_UNTERMINATED", Severity::Medium, "Import lookup table is not terminated",
                        "The lookup table of '" + escape_display(mod.dll_name) +
                            "' runs past the end of its section without a null terminator.");
                    break;
                }
                const std::uint64_t at = thunks->offset + j * thunk_size;
                const std::uint64_t value = plus ? read_le<std::uint64_t>(data_, at).value_or(0)
                                                 : read_le<std::uint32_t>(data_, at).value_or(0);
                if (value == 0) {
                    break;
                }
                ImportedFunction fn;
                if ((value & ordinal_flag) != 0) {
                    fn.ordinal = static_cast<std::uint16_t>(value & 0xFFFFU);
                } else {
                    const auto hint_rva = static_cast<std::uint32_t>(value & 0x7FFFFFFFU);
                    const auto m = map_rva(pe_, hint_rva);
                    if (m && m->available >= 2) {
                        fn.hint = read_le<std::uint16_t>(data_, m->offset).value_or(0);
                        fn.name = cstring_at_offset(m->offset + 2, m->available - 2);
                    } else {
                        fn.name = "<unreadable>";
                    }
                }
                mod.functions.push_back(std::move(fn));
                ++total;
            }
            pe_.imports.push_back(std::move(mod));
            if (total >= limits_.max_total_imports) {
                terminated = true;
                break;
            }
        }
        if (!terminated) {
            add("IMPORT_MODULE_LIMIT_REACHED", Severity::Medium, "Too many imported modules",
                "More than " + std::to_string(limits_.max_import_modules) +
                    " import descriptors; the remainder was not parsed.");
        }
    }

    void parse_exports() {
        const auto dir = pe_.optional->directory(DirectoryIndex::Export);
        if (dir.virtual_address == 0) {
            return;
        }
        const auto offset = rva_to_offset(pe_, dir.virtual_address, kExportDirectorySize);
        if (!offset) {
            add("EXPORT_DIRECTORY_UNMAPPED", Severity::Medium, "Export directory not backed by file data",
                "The export directory RVA " + hex(dir.virtual_address) + " does not map to 40 bytes of file data.");
            return;
        }
        ExportDirectory ex;
        FieldReader r(data_, *offset);
        ex.characteristics = r.get<std::uint32_t>();
        ex.time_date_stamp = r.get<std::uint32_t>();
        ex.major_version = r.get<std::uint16_t>();
        ex.minor_version = r.get<std::uint16_t>();
        const auto name_rva = r.get<std::uint32_t>();
        ex.ordinal_base = r.get<std::uint32_t>();
        ex.number_of_functions = r.get<std::uint32_t>();
        ex.number_of_names = r.get<std::uint32_t>();
        const auto functions_rva = r.get<std::uint32_t>();
        const auto names_rva = r.get<std::uint32_t>();
        const auto ordinals_rva = r.get<std::uint32_t>();
        ex.dll_name = cstring_at_rva(name_rva).value_or("");

        // Clamp table sizes to the configured limit and to what the file holds.
        auto table_entries = [&](std::uint32_t rva, std::uint64_t declared, std::uint64_t entry_size,
                                 const char* what) -> std::pair<std::uint64_t, std::uint64_t> {
            if (declared == 0) {
                return {0, 0};
            }
            std::uint64_t count = std::min<std::uint64_t>(declared, limits_.max_exports);
            const auto m = map_rva(pe_, rva);
            const std::uint64_t fits = m ? m->available / entry_size : 0;
            if (fits < count) {
                add("EXPORT_TABLE_TRUNCATED", Severity::Medium, std::string("Export ") + what + " table truncated",
                    "The export " + std::string(what) + " table declares " + std::to_string(declared) +
                        " entries but only " + std::to_string(fits) + " are backed by file data.");
                count = fits;
            } else if (count < declared) {
                add("EXPORT_LIMIT_REACHED", Severity::Medium, "Export limit reached",
                    "Only the first " + std::to_string(count) + " of " + std::to_string(declared) + " export " + what +
                        " entries were parsed.");
            }
            return {m ? m->offset : 0, count};
        };

        const auto [func_off, func_count] = table_entries(functions_rva, ex.number_of_functions, 4, "address");
        const auto [names_off, names_count] = table_entries(names_rva, ex.number_of_names, 4, "name");
        const auto [ords_off, ords_count] = table_entries(ordinals_rva, ex.number_of_names, 2, "ordinal");

        std::vector<std::string> names(static_cast<std::size_t>(func_count));
        bool bad_ordinal = false;
        for (std::uint64_t k = 0; k < std::min(names_count, ords_count); ++k) {
            const auto name_ptr = read_le<std::uint32_t>(data_, names_off + k * 4).value_or(0);
            const auto index = read_le<std::uint16_t>(data_, ords_off + k * 2).value_or(0);
            if (index >= func_count) {
                bad_ordinal = true;
                continue;
            }
            if (names[index].empty()) {
                names[index] = cstring_at_rva(name_ptr).value_or("<unreadable>");
            }
        }
        if (bad_ordinal) {
            add("EXPORT_NAME_ORDINAL_INVALID", Severity::Medium, "Export name refers to a missing function",
                "At least one entry of the export name-ordinal table points past AddressOfFunctions.");
        }
        const std::uint64_t dir_end = std::uint64_t{dir.virtual_address} + dir.size;
        for (std::uint64_t idx = 0; idx < func_count; ++idx) {
            const auto rva = read_le<std::uint32_t>(data_, func_off + idx * 4).value_or(0);
            if (rva == 0) {
                continue;  // Unused ordinal slot.
            }
            ExportedFunction fn;
            fn.ordinal = static_cast<std::uint32_t>(std::uint64_t{ex.ordinal_base} + idx);
            fn.rva = rva;
            fn.name = std::move(names[static_cast<std::size_t>(idx)]);
            if (rva >= dir.virtual_address && rva < dir_end) {
                fn.forwarder = cstring_at_rva(rva).value_or("<unreadable>");
            }
            ex.functions.push_back(std::move(fn));
        }
        pe_.exports = std::move(ex);
    }

    void parse_resources() {
        const auto dir = pe_.optional->directory(DirectoryIndex::Resource);
        if (dir.virtual_address == 0) {
            return;
        }
        const auto m = map_rva(pe_, dir.virtual_address);
        if (!m) {
            add("RESOURCE_DIRECTORY_UNMAPPED", Severity::Medium, "Resource directory not backed by file data",
                "The resource directory RVA " + hex(dir.virtual_address) + " does not map to file data.");
            return;
        }
        resource_region_ = data_.subspan(static_cast<std::size_t>(m->offset), static_cast<std::size_t>(m->available));
        std::array<std::string, 3> path;
        walk_resource_directory(0, 0, path);
    }

    std::string resource_label(std::uint32_t name_field, int level) {
        if ((name_field & 0x80000000U) == 0) {
            return level == 0 ? resource_type_name(name_field) : std::to_string(name_field);
        }
        const std::uint32_t off = name_field & 0x7FFFFFFFU;
        const auto len = read_le<std::uint16_t>(resource_region_, off);
        if (!len) {
            return "<unreadable>";
        }
        const std::uint64_t chars = std::min<std::uint64_t>(*len, limits_.max_name_length);
        const auto text = subspan_checked(resource_region_, std::uint64_t{off} + 2, chars * 2);
        return text ? utf16le_to_utf8(*text) : "<unreadable>";
    }

    void walk_resource_directory(std::uint32_t dir_offset, int level, std::array<std::string, 3>& path) {
        if (!visited_resource_dirs_.insert(dir_offset).second) {
            add("RESOURCE_LOOP", Severity::Medium, "Resource tree contains a loop",
                "Resource directory at offset " + hex(dir_offset) +
                    " is referenced more than once. Loops are used to crash or hang naive parsers.");
            return;
        }
        const auto named = read_le<std::uint16_t>(resource_region_, std::uint64_t{dir_offset} + 12);
        const auto ids = read_le<std::uint16_t>(resource_region_, std::uint64_t{dir_offset} + 14);
        if (!named || !ids) {
            add("RESOURCE_DIRECTORY_TRUNCATED", Severity::Medium, "Truncated resource directory",
                "A resource directory at offset " + hex(dir_offset) + " lies outside the resource section.");
            return;
        }
        const std::uint32_t count = std::uint32_t{*named} + *ids;
        for (std::uint32_t e = 0; e < count; ++e) {
            if (++resource_entries_visited_ > limits_.max_resources * 4 ||
                pe_.resources.size() >= limits_.max_resources) {
                if (!resource_limit_reported_) {
                    resource_limit_reported_ = true;
                    add("RESOURCE_LIMIT_REACHED", Severity::Medium, "Resource limit reached",
                        "The resource tree is larger than the configured limit; remaining entries were skipped.");
                }
                return;
            }
            const std::uint64_t entry = std::uint64_t{dir_offset} + 16 + std::uint64_t{e} * 8;
            const auto name_field = read_le<std::uint32_t>(resource_region_, entry);
            const auto data_field = read_le<std::uint32_t>(resource_region_, entry + 4);
            if (!name_field || !data_field) {
                add("RESOURCE_DIRECTORY_TRUNCATED", Severity::Medium, "Truncated resource directory",
                    "Resource directory entries at offset " + hex(dir_offset) + " run past the resource section.");
                return;
            }
            path[static_cast<std::size_t>(level)] = resource_label(*name_field, level);
            if ((*data_field & 0x80000000U) != 0) {
                if (level >= 2) {
                    if (!resource_depth_reported_) {
                        resource_depth_reported_ = true;
                        add("RESOURCE_TREE_TOO_DEEP", Severity::Low, "Resource tree deeper than three levels",
                            "Windows resource trees have exactly three levels (type, name, language). Deeper "
                            "levels were ignored.");
                    }
                    continue;
                }
                walk_resource_directory(*data_field & 0x7FFFFFFFU, level + 1, path);
            } else {
                FieldReader r(resource_region_, *data_field);
                ResourceEntry res;
                res.data_rva = r.get<std::uint32_t>();
                res.size = r.get<std::uint32_t>();
                res.codepage = r.get<std::uint32_t>();
                if (!r.ok()) {
                    add("RESOURCE_DATA_ENTRY_TRUNCATED", Severity::Medium, "Truncated resource data entry",
                        "A resource data entry at offset " + hex(*data_field) + " lies outside the resource section.");
                    continue;
                }
                res.type = path[0];
                res.name = level >= 1 ? path[1] : "-";
                res.language = level >= 2 ? path[2] : "-";
                pe_.resources.push_back(std::move(res));
            }
        }
    }

    void parse_debug() {
        const auto dir = pe_.optional->directory(DirectoryIndex::Debug);
        if (dir.virtual_address == 0 || dir.size == 0) {
            return;
        }
        if (dir.size % kDebugEntrySize != 0) {
            add("DEBUG_DIRECTORY_SIZE_UNALIGNED", Severity::Low, "Debug directory size is not a multiple of 28",
                "The debug directory size (" + std::to_string(dir.size) +
                    ") is not a whole number of IMAGE_DEBUG_DIRECTORY entries.");
        }
        const auto m = map_rva(pe_, dir.virtual_address);
        if (!m) {
            add("DEBUG_DIRECTORY_UNMAPPED", Severity::Low, "Debug directory not backed by file data",
                "The debug directory RVA " + hex(dir.virtual_address) + " does not map to file data.");
            return;
        }
        std::uint64_t count = dir.size / kDebugEntrySize;
        if (count > limits_.max_debug_entries) {
            add("DEBUG_LIMIT_REACHED", Severity::Low, "Too many debug entries",
                "Only the first " + std::to_string(limits_.max_debug_entries) + " debug entries were parsed.");
            count = limits_.max_debug_entries;
        }
        count = std::min<std::uint64_t>(count, m->available / kDebugEntrySize);
        for (std::uint64_t i = 0; i < count; ++i) {
            FieldReader r(data_, m->offset + i * kDebugEntrySize);
            DebugEntry d;
            d.characteristics = r.get<std::uint32_t>();
            d.time_date_stamp = r.get<std::uint32_t>();
            d.major_version = r.get<std::uint16_t>();
            d.minor_version = r.get<std::uint16_t>();
            d.type = r.get<std::uint32_t>();
            d.size_of_data = r.get<std::uint32_t>();
            d.address_of_raw_data = r.get<std::uint32_t>();
            d.pointer_to_raw_data = r.get<std::uint32_t>();
            if (d.type == 2) {
                d.codeview = parse_codeview(d);
            }
            pe_.debug.push_back(std::move(d));
        }
    }

    std::optional<CodeViewInfo> parse_codeview(const DebugEntry& d) const {
        std::optional<Bytes> blob = subspan_checked(data_, d.pointer_to_raw_data, d.size_of_data);
        if ((!blob || d.pointer_to_raw_data == 0) && d.address_of_raw_data != 0) {
            if (const auto off = rva_to_offset(pe_, d.address_of_raw_data, d.size_of_data)) {
                blob = subspan_checked(data_, *off, d.size_of_data);
            }
        }
        if (!blob || blob->size() < 16) {
            return std::nullopt;
        }
        CodeViewInfo cv;
        cv.signature.assign(reinterpret_cast<const char*>(blob->data()), 4);
        auto path_from = [&](std::size_t start) {
            std::string out;
            for (std::size_t i = start; i < blob->size() && out.size() < limits_.max_name_length; ++i) {
                if ((*blob)[i] == 0) {
                    break;
                }
                out.push_back(static_cast<char>((*blob)[i]));
            }
            return out;
        };
        if (cv.signature == "RSDS" && blob->size() >= 24) {
            cv.guid = format_guid(blob->subspan(4, 16));
            cv.age = read_le<std::uint32_t>(*blob, 20).value_or(0);
            cv.pdb_path = path_from(24);
        } else if (cv.signature == "NB10") {
            cv.guid = hex(read_le<std::uint32_t>(*blob, 8).value_or(0), 8);
            cv.age = read_le<std::uint32_t>(*blob, 12).value_or(0);
            cv.pdb_path = path_from(16);
        } else {
            return std::nullopt;
        }
        return cv;
    }

    void parse_security() {
        const auto dir = pe_.optional->directory(DirectoryIndex::Security);
        if (dir.virtual_address == 0 || dir.size == 0) {
            return;
        }
        SecurityDirectory sd;
        sd.file_offset = dir.virtual_address;
        sd.size = dir.size;
        const std::uint64_t end = std::uint64_t{dir.virtual_address} + dir.size;
        if (end > data_.size()) {
            add("SECURITY_DIRECTORY_OUT_OF_FILE", Severity::Medium, "Certificate table extends past end of file",
                "The certificate table spans " + hex(dir.virtual_address) + "-" + hex(end) +
                    " (file offsets) but the file is only " + std::to_string(data_.size()) +
                    " bytes long. A signed file may have been truncated.");
        }
        const std::uint64_t limit = std::min<std::uint64_t>(end, data_.size());
        std::uint64_t pos = dir.virtual_address;
        while (pos + 8 <= limit && sd.certificates.size() < limits_.max_certificates) {
            Certificate cert;
            cert.file_offset = pos;
            cert.length = read_le<std::uint32_t>(data_, pos).value_or(0);
            cert.revision = read_le<std::uint16_t>(data_, pos + 4).value_or(0);
            cert.certificate_type = read_le<std::uint16_t>(data_, pos + 6).value_or(0);
            sd.certificates.push_back(cert);
            if (cert.length < 8) {
                add("CERTIFICATE_LENGTH_INVALID", Severity::Medium, "Invalid certificate entry length",
                    "WIN_CERTIFICATE at offset " + hex(pos) + " declares a length of " + std::to_string(cert.length) +
                        " bytes, smaller than its own header.");
                break;
            }
            pos += (std::uint64_t{cert.length} + 7) & ~std::uint64_t{7};  // Entries are 8-byte aligned.
        }
        pe_.security = std::move(sd);
    }

    void compute_checksum() {
        if (range_in_bounds(data_.size(), checksum_offset_, 4)) {
            pe_.computed_checksum = compute_pe_checksum(data_, checksum_offset_);
        }
    }

    void compute_overlay() {
        const std::uint64_t size = data_.size();
        std::uint64_t end = pe_.optional ? std::min<std::uint64_t>(pe_.optional->size_of_headers, size) : 0;
        end = std::max(end, std::min(section_table_end_, size));
        for (const auto& s : pe_.sections) {
            if (s.size_of_raw_data > 0 && s.pointer_to_raw_data < size) {
                end = std::max(
                    end, std::min<std::uint64_t>(std::uint64_t{s.pointer_to_raw_data} + s.size_of_raw_data, size));
            }
        }
        if (end >= size) {
            return;
        }
        // The certificate table is appended after the image by design; it is
        // not considered overlay data.
        std::uint64_t cert_begin = size;
        std::uint64_t cert_end = size;
        if (pe_.security && pe_.security->file_offset >= end && pe_.security->file_offset < size) {
            cert_begin = pe_.security->file_offset;
            cert_end = std::min<std::uint64_t>(cert_begin + pe_.security->size, size);
        }
        EntropyAccumulator acc;
        Overlay ov;
        ov.offset = cert_begin == end ? cert_end : end;
        acc.add(data_.subspan(static_cast<std::size_t>(end), static_cast<std::size_t>(cert_begin - end)));
        acc.add(data_.subspan(static_cast<std::size_t>(cert_end), static_cast<std::size_t>(size - cert_end)));
        ov.size = acc.total();
        ov.entropy = acc.value();
        if (ov.size > 0) {
            pe_.overlay = ov;
        }
    }

    Bytes data_;
    ParseLimits limits_;
    PeFile pe_;
    std::uint64_t checksum_offset_ = 0;
    std::uint64_t section_table_end_ = 0;
    Bytes resource_region_;
    std::set<std::uint32_t> visited_resource_dirs_;
    std::size_t resource_entries_visited_ = 0;
    bool resource_limit_reported_ = false;
    bool resource_depth_reported_ = false;
};

}  // namespace

PeFile parse_pe(Bytes data, const ParseLimits& limits) {
    return Parser(data, limits).run();
}

}  // namespace peparser
