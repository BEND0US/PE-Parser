// SPDX-License-Identifier: MIT
//
// Data model produced by the PE parser. All structures are plain values that
// own their data; nothing points back into the analysed file buffer.
#pragma once

#include <array>
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace peparser {

// --- Constants --------------------------------------------------------------

inline constexpr std::uint16_t kDosMagic = 0x5A4D;         // "MZ"
inline constexpr std::uint32_t kPeSignature = 0x00004550;  // "PE\0\0"
inline constexpr std::uint16_t kPe32Magic = 0x010B;
inline constexpr std::uint16_t kPe32PlusMagic = 0x020B;
inline constexpr std::size_t kDosHeaderSize = 64;
inline constexpr std::size_t kCoffHeaderSize = 20;
inline constexpr std::size_t kSectionHeaderSize = 40;
inline constexpr std::size_t kNumberOfDirectoryEntries = 16;

enum class DirectoryIndex : std::size_t {
    Export = 0,
    Import = 1,
    Resource = 2,
    Exception = 3,
    Security = 4,
    BaseReloc = 5,
    Debug = 6,
    Architecture = 7,
    GlobalPtr = 8,
    Tls = 9,
    LoadConfig = 10,
    BoundImport = 11,
    Iat = 12,
    DelayImport = 13,
    ClrRuntime = 14,
    Reserved = 15,
};

namespace scn {
inline constexpr std::uint32_t kCntCode = 0x00000020;
inline constexpr std::uint32_t kCntInitializedData = 0x00000040;
inline constexpr std::uint32_t kCntUninitializedData = 0x00000080;
inline constexpr std::uint32_t kMemDiscardable = 0x02000000;
inline constexpr std::uint32_t kMemShared = 0x10000000;
inline constexpr std::uint32_t kMemExecute = 0x20000000;
inline constexpr std::uint32_t kMemRead = 0x40000000;
inline constexpr std::uint32_t kMemWrite = 0x80000000;
}  // namespace scn

namespace coff {
inline constexpr std::uint16_t kRelocsStripped = 0x0001;
inline constexpr std::uint16_t kExecutableImage = 0x0002;
inline constexpr std::uint16_t kDll = 0x2000;
}  // namespace coff

// --- Findings ---------------------------------------------------------------

enum class Severity { Info, Low, Medium, High };

enum class FindingCategory {
    Structure,  ///< The file deviates from the PE/COFF specification.
    Indicator,  ///< A heuristic worth a closer look; not evidence on its own.
};

/// A single explainable observation. `description` always states what was
/// observed and why it may matter, including common benign explanations.
struct Finding {
    std::string id;  ///< Stable identifier, e.g. "SECTION_WX".
    Severity severity = Severity::Info;
    FindingCategory category = FindingCategory::Structure;
    std::string title;
    std::string description;
};

// --- Headers ----------------------------------------------------------------

struct DosHeader {
    std::uint16_t e_magic = 0;
    std::uint16_t e_cblp = 0;
    std::uint16_t e_cp = 0;
    std::uint16_t e_crlc = 0;
    std::uint16_t e_cparhdr = 0;
    std::uint16_t e_minalloc = 0;
    std::uint16_t e_maxalloc = 0;
    std::uint16_t e_ss = 0;
    std::uint16_t e_sp = 0;
    std::uint16_t e_csum = 0;
    std::uint16_t e_ip = 0;
    std::uint16_t e_cs = 0;
    std::uint16_t e_lfarlc = 0;
    std::uint16_t e_ovno = 0;
    std::uint16_t e_oemid = 0;
    std::uint16_t e_oeminfo = 0;
    std::uint32_t e_lfanew = 0;
};

struct CoffHeader {
    std::uint16_t machine = 0;
    std::uint16_t number_of_sections = 0;
    std::uint32_t time_date_stamp = 0;
    std::uint32_t pointer_to_symbol_table = 0;
    std::uint32_t number_of_symbols = 0;
    std::uint16_t size_of_optional_header = 0;
    std::uint16_t characteristics = 0;
};

struct DataDirectory {
    std::uint32_t virtual_address = 0;
    std::uint32_t size = 0;
};

struct OptionalHeader {
    std::uint16_t magic = 0;
    std::uint8_t major_linker_version = 0;
    std::uint8_t minor_linker_version = 0;
    std::uint32_t size_of_code = 0;
    std::uint32_t size_of_initialized_data = 0;
    std::uint32_t size_of_uninitialized_data = 0;
    std::uint32_t address_of_entry_point = 0;
    std::uint32_t base_of_code = 0;
    std::optional<std::uint32_t> base_of_data;  ///< PE32 only.
    std::uint64_t image_base = 0;
    std::uint32_t section_alignment = 0;
    std::uint32_t file_alignment = 0;
    std::uint16_t major_os_version = 0;
    std::uint16_t minor_os_version = 0;
    std::uint16_t major_image_version = 0;
    std::uint16_t minor_image_version = 0;
    std::uint16_t major_subsystem_version = 0;
    std::uint16_t minor_subsystem_version = 0;
    std::uint32_t win32_version_value = 0;
    std::uint32_t size_of_image = 0;
    std::uint32_t size_of_headers = 0;
    std::uint32_t checksum = 0;
    std::uint16_t subsystem = 0;
    std::uint16_t dll_characteristics = 0;
    std::uint64_t size_of_stack_reserve = 0;
    std::uint64_t size_of_stack_commit = 0;
    std::uint64_t size_of_heap_reserve = 0;
    std::uint64_t size_of_heap_commit = 0;
    std::uint32_t loader_flags = 0;
    std::uint32_t number_of_rva_and_sizes = 0;
    /// Only the directories actually present (at most 16).
    std::vector<DataDirectory> data_directories;

    [[nodiscard]] bool is_pe32_plus() const noexcept { return magic == kPe32PlusMagic; }
    [[nodiscard]] DataDirectory directory(DirectoryIndex index) const noexcept {
        const auto i = static_cast<std::size_t>(index);
        return i < data_directories.size() ? data_directories[i] : DataDirectory{};
    }
};

struct Section {
    /// Section name. GNU-style long names ("/123") are resolved through the
    /// COFF string table when possible. May contain arbitrary bytes.
    std::string name;
    std::string raw_name;  ///< The 8-byte header name up to the first NUL.
    std::uint32_t virtual_size = 0;
    std::uint32_t virtual_address = 0;
    std::uint32_t size_of_raw_data = 0;
    std::uint32_t pointer_to_raw_data = 0;
    std::uint32_t pointer_to_relocations = 0;
    std::uint32_t pointer_to_linenumbers = 0;
    std::uint16_t number_of_relocations = 0;
    std::uint16_t number_of_linenumbers = 0;
    std::uint32_t characteristics = 0;
    double entropy = 0.0;
    std::uint64_t entropy_sample_size = 0;  ///< Bytes of raw data actually present in the file.
};

// --- Directories --------------------------------------------------------------

struct ImportedFunction {
    std::string name;  ///< Empty for ordinal imports.
    std::optional<std::uint16_t> ordinal;
    std::uint16_t hint = 0;
};

struct ImportedModule {
    std::string dll_name;
    std::uint32_t original_first_thunk = 0;
    std::uint32_t first_thunk = 0;
    std::uint32_t time_date_stamp = 0;
    std::vector<ImportedFunction> functions;
};

struct ExportedFunction {
    std::uint32_t ordinal = 0;  ///< Biased ordinal (Base + index).
    std::uint32_t rva = 0;
    std::string name;       ///< Empty if exported by ordinal only.
    std::string forwarder;  ///< "DLL.Function" when the export is forwarded.
};

struct ExportDirectory {
    std::string dll_name;
    std::uint32_t characteristics = 0;
    std::uint32_t time_date_stamp = 0;
    std::uint16_t major_version = 0;
    std::uint16_t minor_version = 0;
    std::uint32_t ordinal_base = 0;
    std::uint32_t number_of_functions = 0;
    std::uint32_t number_of_names = 0;
    std::vector<ExportedFunction> functions;
};

/// One leaf of the resource tree (type / name / language).
struct ResourceEntry {
    std::string type;  ///< Symbolic name such as "RT_ICON", a numeric id, or a string name.
    std::string name;
    std::string language;  ///< Numeric language id (e.g. "1033") or a string name.
    std::uint32_t data_rva = 0;
    std::uint32_t size = 0;
    std::uint32_t codepage = 0;
};

struct CodeViewInfo {
    std::string signature;  ///< "RSDS" (PDB 7.0) or "NB10" (PDB 2.0).
    std::string guid;       ///< Formatted GUID for RSDS, signature for NB10.
    std::uint32_t age = 0;
    std::string pdb_path;
};

struct DebugEntry {
    std::uint32_t characteristics = 0;
    std::uint32_t time_date_stamp = 0;
    std::uint16_t major_version = 0;
    std::uint16_t minor_version = 0;
    std::uint32_t type = 0;
    std::uint32_t size_of_data = 0;
    std::uint32_t address_of_raw_data = 0;
    std::uint32_t pointer_to_raw_data = 0;
    std::optional<CodeViewInfo> codeview;
};

/// WIN_CERTIFICATE header. The PKCS#7 payload is not parsed or verified.
struct Certificate {
    std::uint64_t file_offset = 0;
    std::uint32_t length = 0;
    std::uint16_t revision = 0;
    std::uint16_t certificate_type = 0;
};

struct SecurityDirectory {
    std::uint32_t file_offset = 0;  ///< Note: a file offset, not an RVA.
    std::uint32_t size = 0;
    std::vector<Certificate> certificates;
};

struct Overlay {
    std::uint64_t offset = 0;
    std::uint64_t size = 0;
    double entropy = 0.0;
};

// --- Whole file ---------------------------------------------------------------

struct PeFile {
    std::uint64_t file_size = 0;
    bool has_dos_header = false;
    bool has_pe_signature = false;
    bool is_pe = false;  ///< True when headers were complete enough to analyse.

    DosHeader dos;
    CoffHeader coff;
    std::optional<OptionalHeader> optional;
    std::vector<Section> sections;
    std::vector<ImportedModule> imports;
    std::optional<ExportDirectory> exports;
    std::vector<ResourceEntry> resources;
    std::vector<DebugEntry> debug;
    std::optional<SecurityDirectory> security;
    std::optional<Overlay> overlay;
    std::optional<std::uint32_t> computed_checksum;

    std::vector<Finding> findings;

    [[nodiscard]] bool is_pe32_plus() const noexcept { return optional && optional->is_pe32_plus(); }
    [[nodiscard]] bool is_dll() const noexcept { return (coff.characteristics & coff::kDll) != 0; }
};

// --- Symbolic names -------------------------------------------------------------

[[nodiscard]] const char* to_string(Severity severity) noexcept;
[[nodiscard]] const char* to_string(FindingCategory category) noexcept;
[[nodiscard]] std::string machine_name(std::uint16_t machine);
[[nodiscard]] std::string subsystem_name(std::uint16_t subsystem);
[[nodiscard]] const char* directory_name(std::size_t index) noexcept;
[[nodiscard]] std::string resource_type_name(std::uint32_t id);
[[nodiscard]] std::string debug_type_name(std::uint32_t type);
[[nodiscard]] std::string certificate_type_name(std::uint16_t type);
[[nodiscard]] std::vector<std::string> coff_characteristic_flags(std::uint16_t value);
[[nodiscard]] std::vector<std::string> dll_characteristic_flags(std::uint16_t value);
[[nodiscard]] std::vector<std::string> section_characteristic_flags(std::uint32_t value);
/// Compact "R-X" style permission string for a section.
[[nodiscard]] std::string section_permissions(std::uint32_t characteristics);

}  // namespace peparser
