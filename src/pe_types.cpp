// SPDX-License-Identifier: MIT
#include "peparser/pe_types.hpp"

#include <utility>

#include "peparser/text.hpp"

namespace peparser {
namespace {

template <typename T>
struct FlagName {
    T flag;
    const char* name;
};

template <typename T, std::size_t N>
std::vector<std::string> decode_flags(T value, const FlagName<T> (&table)[N]) {
    std::vector<std::string> out;
    T known = 0;
    for (const auto& entry : table) {
        if ((value & entry.flag) == entry.flag && entry.flag != 0) {
            out.emplace_back(entry.name);
        }
        known = static_cast<T>(known | entry.flag);
    }
    const auto unknown = static_cast<T>(value & static_cast<T>(~known));
    if (unknown != 0) {
        out.push_back("UNKNOWN(" + hex(unknown) + ")");
    }
    return out;
}

}  // namespace

const char* to_string(Severity severity) noexcept {
    switch (severity) {
        case Severity::Info:
            return "info";
        case Severity::Low:
            return "low";
        case Severity::Medium:
            return "medium";
        case Severity::High:
            return "high";
    }
    return "unknown";
}

const char* to_string(FindingCategory category) noexcept {
    return category == FindingCategory::Structure ? "structure" : "indicator";
}

std::string machine_name(std::uint16_t machine) {
    switch (machine) {
        case 0x0000:
            return "Unknown";
        case 0x014C:
            return "x86 (i386)";
        case 0x0166:
            return "MIPS R4000";
        case 0x01C0:
            return "ARM";
        case 0x01C2:
            return "ARM Thumb";
        case 0x01C4:
            return "ARMv7 Thumb-2 (ARMNT)";
        case 0x0200:
            return "Intel Itanium (IA-64)";
        case 0x5032:
            return "RISC-V 32";
        case 0x5064:
            return "RISC-V 64";
        case 0x6232:
            return "LoongArch 32";
        case 0x6264:
            return "LoongArch 64";
        case 0x8664:
            return "x86-64 (AMD64)";
        case 0xA641:
            return "ARM64EC";
        case 0xA64E:
            return "ARM64X";
        case 0xAA64:
            return "ARM64";
        case 0x0EBC:
            return "EFI Byte Code";
        default:
            return "Unrecognized (" + hex(machine, 4) + ")";
    }
}

std::string subsystem_name(std::uint16_t subsystem) {
    switch (subsystem) {
        case 0:
            return "Unknown";
        case 1:
            return "Native";
        case 2:
            return "Windows GUI";
        case 3:
            return "Windows Console";
        case 5:
            return "OS/2 Console";
        case 7:
            return "POSIX Console";
        case 8:
            return "Native Win9x Driver";
        case 9:
            return "Windows CE GUI";
        case 10:
            return "EFI Application";
        case 11:
            return "EFI Boot Service Driver";
        case 12:
            return "EFI Runtime Driver";
        case 13:
            return "EFI ROM";
        case 14:
            return "Xbox";
        case 16:
            return "Windows Boot Application";
        default:
            return "Unrecognized (" + std::to_string(subsystem) + ")";
    }
}

const char* directory_name(std::size_t index) noexcept {
    static constexpr const char* names[kNumberOfDirectoryEntries] = {
        "Export", "Import",       "Resource",       "Exception", "Security",    "Base Relocation",
        "Debug",  "Architecture", "Global Pointer", "TLS",       "Load Config", "Bound Import",
        "IAT",    "Delay Import", "CLR Runtime",    "Reserved"};
    return index < kNumberOfDirectoryEntries ? names[index] : "Invalid";
}

std::string resource_type_name(std::uint32_t id) {
    switch (id) {
        case 1:
            return "RT_CURSOR";
        case 2:
            return "RT_BITMAP";
        case 3:
            return "RT_ICON";
        case 4:
            return "RT_MENU";
        case 5:
            return "RT_DIALOG";
        case 6:
            return "RT_STRING";
        case 7:
            return "RT_FONTDIR";
        case 8:
            return "RT_FONT";
        case 9:
            return "RT_ACCELERATOR";
        case 10:
            return "RT_RCDATA";
        case 11:
            return "RT_MESSAGETABLE";
        case 12:
            return "RT_GROUP_CURSOR";
        case 14:
            return "RT_GROUP_ICON";
        case 16:
            return "RT_VERSION";
        case 17:
            return "RT_DLGINCLUDE";
        case 19:
            return "RT_PLUGPLAY";
        case 20:
            return "RT_VXD";
        case 21:
            return "RT_ANICURSOR";
        case 22:
            return "RT_ANIICON";
        case 23:
            return "RT_HTML";
        case 24:
            return "RT_MANIFEST";
        default:
            return std::to_string(id);
    }
}

std::string debug_type_name(std::uint32_t type) {
    switch (type) {
        case 0:
            return "UNKNOWN";
        case 1:
            return "COFF";
        case 2:
            return "CODEVIEW";
        case 3:
            return "FPO";
        case 4:
            return "MISC";
        case 5:
            return "EXCEPTION";
        case 6:
            return "FIXUP";
        case 7:
            return "OMAP_TO_SRC";
        case 8:
            return "OMAP_FROM_SRC";
        case 9:
            return "BORLAND";
        case 10:
            return "RESERVED10";
        case 11:
            return "CLSID";
        case 12:
            return "VC_FEATURE";
        case 13:
            return "POGO";
        case 14:
            return "ILTCG";
        case 15:
            return "MPX";
        case 16:
            return "REPRO";
        case 20:
            return "EX_DLLCHARACTERISTICS";
        default:
            return "TYPE_" + std::to_string(type);
    }
}

std::string certificate_type_name(std::uint16_t type) {
    switch (type) {
        case 0x0001:
            return "X509";
        case 0x0002:
            return "PKCS_SIGNED_DATA";
        case 0x0003:
            return "RESERVED_1";
        case 0x0004:
            return "TS_STACK_SIGNED";
        default:
            return "Unknown (" + hex(type, 4) + ")";
    }
}

std::vector<std::string> coff_characteristic_flags(std::uint16_t value) {
    static constexpr FlagName<std::uint16_t> table[] = {{0x0001, "RELOCS_STRIPPED"},
                                                        {0x0002, "EXECUTABLE_IMAGE"},
                                                        {0x0004, "LINE_NUMS_STRIPPED"},
                                                        {0x0008, "LOCAL_SYMS_STRIPPED"},
                                                        {0x0010, "AGGRESSIVE_WS_TRIM"},
                                                        {0x0020, "LARGE_ADDRESS_AWARE"},
                                                        {0x0040, "RESERVED_0040"},
                                                        {0x0080, "BYTES_REVERSED_LO"},
                                                        {0x0100, "32BIT_MACHINE"},
                                                        {0x0200, "DEBUG_STRIPPED"},
                                                        {0x0400, "REMOVABLE_RUN_FROM_SWAP"},
                                                        {0x0800, "NET_RUN_FROM_SWAP"},
                                                        {0x1000, "SYSTEM"},
                                                        {0x2000, "DLL"},
                                                        {0x4000, "UP_SYSTEM_ONLY"},
                                                        {0x8000, "BYTES_REVERSED_HI"}};
    return decode_flags(value, table);
}

std::vector<std::string> dll_characteristic_flags(std::uint16_t value) {
    static constexpr FlagName<std::uint16_t> table[] = {
        {0x0020, "HIGH_ENTROPY_VA"}, {0x0040, "DYNAMIC_BASE"},         {0x0080, "FORCE_INTEGRITY"},
        {0x0100, "NX_COMPAT"},       {0x0200, "NO_ISOLATION"},         {0x0400, "NO_SEH"},
        {0x0800, "NO_BIND"},         {0x1000, "APPCONTAINER"},         {0x2000, "WDM_DRIVER"},
        {0x4000, "GUARD_CF"},        {0x8000, "TERMINAL_SERVER_AWARE"}};
    return decode_flags(value, table);
}

std::vector<std::string> section_characteristic_flags(std::uint32_t value) {
    static constexpr FlagName<std::uint32_t> table[] = {{0x00000008, "TYPE_NO_PAD"},
                                                        {0x00000020, "CNT_CODE"},
                                                        {0x00000040, "CNT_INITIALIZED_DATA"},
                                                        {0x00000080, "CNT_UNINITIALIZED_DATA"},
                                                        {0x00000100, "LNK_OTHER"},
                                                        {0x00000200, "LNK_INFO"},
                                                        {0x00000800, "LNK_REMOVE"},
                                                        {0x00001000, "LNK_COMDAT"},
                                                        {0x00008000, "GPREL"},
                                                        {0x01000000, "LNK_NRELOC_OVFL"},
                                                        {0x02000000, "MEM_DISCARDABLE"},
                                                        {0x04000000, "MEM_NOT_CACHED"},
                                                        {0x08000000, "MEM_NOT_PAGED"},
                                                        {0x10000000, "MEM_SHARED"},
                                                        {0x20000000, "MEM_EXECUTE"},
                                                        {0x40000000, "MEM_READ"},
                                                        {0x80000000, "MEM_WRITE"}};
    auto flags = decode_flags(value & ~0x00F00000U, table);
    // Bits 20-23 encode the object-file alignment, not independent flags.
    if (const std::uint32_t align = (value >> 20U) & 0xFU; align != 0) {
        flags.push_back("ALIGN_" + std::to_string(1U << (align - 1U)) + "BYTES");
    }
    return flags;
}

std::string section_permissions(std::uint32_t characteristics) {
    std::string out = "---";
    if ((characteristics & scn::kMemRead) != 0)
        out[0] = 'R';
    if ((characteristics & scn::kMemWrite) != 0)
        out[1] = 'W';
    if ((characteristics & scn::kMemExecute) != 0)
        out[2] = 'X';
    return out;
}

}  // namespace peparser
