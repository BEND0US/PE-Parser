// SPDX-License-Identifier: MIT
#include "peparser/analysis.hpp"

#include <algorithm>
#include <chrono>
#include <string_view>
#include <utility>

#include "peparser/hash.hpp"
#include "peparser/text.hpp"

namespace peparser {
namespace {

constexpr std::int64_t kPeEraStart = 725846400;  // 1993-01-01, first Windows NT release year.
constexpr std::uint64_t kMinEntropySample = 512;

struct PackerSignature {
    std::string_view section_name;
    std::string_view tool;
};

constexpr PackerSignature kPackerSections[] = {{"UPX0", "UPX"},
                                               {"UPX1", "UPX"},
                                               {"UPX2", "UPX"},
                                               {".UPX0", "UPX"},
                                               {".UPX1", "UPX"},
                                               {".aspack", "ASPack"},
                                               {".adata", "ASPack"},
                                               {".MPRESS1", "MPRESS"},
                                               {".MPRESS2", "MPRESS"},
                                               {".petite", "Petite"},
                                               {".nsp0", "NsPack"},
                                               {".nsp1", "NsPack"},
                                               {".vmp0", "VMProtect"},
                                               {".vmp1", "VMProtect"},
                                               {".vmp2", "VMProtect"},
                                               {".themida", "Themida"},
                                               {".winlice", "WinLicense"},
                                               {".enigma1", "Enigma Protector"},
                                               {".enigma2", "Enigma Protector"},
                                               {".RLPack", "RLPack"},
                                               {"FSG!", "FSG"},
                                               {"MEW", "MEW"},
                                               {".packed", "generic packer"},
                                               {"PEC2", "PECompact"},
                                               {"PECompact2", "PECompact"},
                                               {".perplex", "Perplex PE-Protector"},
                                               {".yP", "Y0da Protector"},
                                               {".y0da", "Y0da Protector"},
                                               {".boom", "The Boomerang"}};

Finding indicator(std::string id, Severity severity, std::string title, std::string description) {
    return {std::move(id), severity, FindingCategory::Indicator, std::move(title), std::move(description)};
}

std::string quoted_section(const Section& s) {
    return "\"" + escape_display(s.name) + "\"";
}

bool name_is_printable(const std::string& name) {
    return !name.empty() && std::all_of(name.begin(), name.end(), [](char c) { return c >= 0x21 && c <= 0x7E; });
}

const Section* section_for_rva(const PeFile& pe, std::uint32_t rva, std::size_t* index = nullptr) {
    for (std::size_t i = 0; i < pe.sections.size(); ++i) {
        const auto& s = pe.sections[i];
        const std::uint64_t size = std::max(s.virtual_size, s.size_of_raw_data);
        if (rva >= s.virtual_address && rva - s.virtual_address < size) {
            if (index != nullptr) {
                *index = i;
            }
            return &s;
        }
    }
    return nullptr;
}

void section_indicators(const PeFile& pe, const AnalysisOptions& opt, std::vector<Finding>& out) {
    for (const auto& s : pe.sections) {
        const auto name = quoted_section(s);
        const bool exec = (s.characteristics & scn::kMemExecute) != 0;
        const bool write = (s.characteristics & scn::kMemWrite) != 0;

        if (s.entropy_sample_size >= kMinEntropySample && s.entropy >= opt.high_entropy_threshold) {
            // The weight of high entropy depends on what the section holds.
            const bool debug = s.name.rfind(".debug", 0) == 0 || s.name.rfind(".zdebug", 0) == 0 ||
                               (!exec && (s.characteristics & scn::kMemDiscardable) != 0);
            const bool resources = s.name == ".rsrc";
            Severity severity = Severity::Low;
            std::string context =
                "Compressed or encrypted data in a data section can be an embedded payload, but is also common "
                "for compressed assets and installers.";
            if (exec) {
                severity = Severity::Medium;
                context =
                    "The section is executable, so the high entropy suggests packed or encrypted code that is "
                    "decoded at run time. This is common in malware, but also in protected commercial "
                    "software.";
            } else if (debug) {
                severity = Severity::Info;
                context =
                    "The section is debug information or discardable; toolchains such as Go and MinGW store "
                    "DWARF debug data compressed, which explains high entropy.";
            } else if (resources) {
                context =
                    "Resource sections often contain compressed images (PNG icons) or archives, which "
                    "naturally have high entropy; embedded encrypted payloads look the same.";
            }
            out.push_back(indicator("SECTION_HIGH_ENTROPY", severity, "High-entropy section " + name,
                                    "Section " + name + " has an entropy of " + format_fixed(s.entropy, 3) +
                                        " bits/byte (threshold " + format_fixed(opt.high_entropy_threshold, 2) +
                                        "). Values close to 8 indicate compressed or encrypted data. " + context));
        }
        if (exec && write) {
            out.push_back(indicator(
                "SECTION_WX", Severity::Medium, "Section " + name + " is writable and executable",
                "Section " + name +
                    " has both MEM_WRITE and MEM_EXECUTE. Compilers keep code and writable data "
                    "apart; W+X memory is typical of self-modifying code, unpacking stubs and some JIT or legacy "
                    "toolchains."));
        }
        if (exec && s.size_of_raw_data == 0 && s.virtual_size > 0) {
            out.push_back(indicator(
                "SECTION_EXEC_NO_RAW_DATA", Severity::Medium, "Executable section " + name + " has no file data",
                "Section " + name + " is executable and occupies " + hex(s.virtual_size) +
                    " bytes of memory but has no raw data in the file. Its contents must be produced at run time, "
                    "the classic layout of packers such as UPX."));
        } else if (s.size_of_raw_data > 0 && s.virtual_size > 0x10000 && s.virtual_size / 8 > s.size_of_raw_data &&
                   (exec || write)) {
            out.push_back(indicator(
                "SECTION_VIRTUAL_MUCH_LARGER", Severity::Low, "Section " + name + " grows heavily in memory",
                "Section " + name + " is " + hex(s.virtual_size) + " bytes in memory but only " +
                    hex(s.size_of_raw_data) +
                    " bytes in the file. Large uninitialized areas are normal for "
                    "data (.bss), but in executable or writable sections they may be space reserved for unpacked "
                    "code."));
        }
        if (exec && (s.characteristics & scn::kCntCode) == 0) {
            out.push_back(indicator(
                "SECTION_EXEC_WITHOUT_CODE_FLAG", Severity::Low, "Executable section " + name + " not marked as code",
                "Section " + name +
                    " is executable but lacks IMAGE_SCN_CNT_CODE. Linkers set both together; a "
                    "mismatch suggests the section table was produced or modified by another tool."));
        }
        if (!name_is_printable(s.name)) {
            out.push_back(indicator(
                "SECTION_NAME_UNUSUAL", Severity::Low, "Unusual section name " + name,
                "The section name is empty or contains non-printable characters. Linkers emit readable names; "
                "odd names are often produced by packers or obfuscators."));
        }
        for (const auto& sig : kPackerSections) {
            if (s.name == sig.section_name) {
                out.push_back(indicator(
                    "SECTION_NAME_PACKER", Severity::Info, "Section name " + name + " matches " + std::string(sig.tool),
                    "Section " + name + " has the name used by " + std::string(sig.tool) +
                        ". Section names are trivial to change, so this is a hint only; packers are also used "
                        "legitimately to reduce file size or protect intellectual property."));
                break;
            }
        }
    }
}

void entry_point_indicators(const PeFile& pe, std::vector<Finding>& out) {
    const auto& oh = *pe.optional;
    const std::uint32_t ep = oh.address_of_entry_point;
    if (ep == 0 || ep >= oh.size_of_image) {
        return;  // Already reported as structural findings.
    }
    std::size_t index = 0;
    const Section* s = section_for_rva(pe, ep, &index);
    if (s == nullptr) {
        const bool in_headers = ep < oh.size_of_headers;
        out.push_back(
            indicator(in_headers ? "ENTRY_POINT_IN_HEADERS" : "ENTRY_POINT_OUTSIDE_SECTIONS", Severity::Medium,
                      in_headers ? "Entry point lies inside the PE headers" : "Entry point is not inside any section",
                      "AddressOfEntryPoint " + hex(ep) +
                          " does not belong to any section. Normal executables start in a code section; this layout is "
                          "produced by hand-crafted files and some packers."));
        return;
    }
    if ((s->characteristics & scn::kMemExecute) == 0) {
        out.push_back(
            indicator("ENTRY_POINT_NOT_EXECUTABLE", Severity::Medium, "Entry point in non-executable section",
                      "The entry point lies in section " + quoted_section(*s) +
                          ", which is not marked executable. With DEP the program would crash unless permissions are "
                          "changed at run time; this is common in damaged or deliberately confusing files."));
    }
    if (pe.sections.size() > 1 && index == pe.sections.size() - 1 && (s->characteristics & scn::kCntCode) == 0) {
        out.push_back(indicator(
            "ENTRY_POINT_IN_LAST_SECTION", Severity::Low, "Entry point in the last section",
            "The entry point lies in the last section (" + quoted_section(*s) +
                ") which is not a regular code section. Packers and file infectors often append their stub as a "
                "new last section."));
    }
}

void import_indicators(const PeFile& pe, std::vector<Finding>& out) {
    const bool dotnet = pe.optional->directory(DirectoryIndex::ClrRuntime).virtual_address != 0;
    std::size_t total = 0;
    bool get_proc = false;
    bool load_library = false;
    for (const auto& mod : pe.imports) {
        for (const auto& fn : mod.functions) {
            ++total;
            get_proc = get_proc || fn.name == "GetProcAddress";
            load_library = load_library || fn.name.rfind("LoadLibrary", 0) == 0 || fn.name == "LdrLoadDll";
        }
    }
    if (pe.imports.empty() && !pe.is_dll()) {
        out.push_back(indicator(
            "NO_IMPORTS", Severity::Low, "Executable has no imports",
            "The image imports no functions. Almost every Windows program imports at least kernel32.dll; an "
            "empty import table suggests the code resolves APIs manually, as packers and shellcode loaders do. "
            "Native drivers and tiny test files are benign exceptions."));
    } else if (!dotnet && total > 0 && total <= 10 && get_proc && load_library) {
        out.push_back(
            indicator("MINIMAL_IMPORTS_DYNAMIC_RESOLUTION", Severity::Low, "Few imports with dynamic API resolution",
                      "The image imports only " + std::to_string(total) +
                          " functions including LoadLibrary and GetProcAddress. This combination lets code resolve the "
                          "rest of its APIs at run time, hiding them from static analysis; it is typical of packed "
                          "executables."));
    }
}

void header_indicators(const PeFile& pe, const AnalysisOptions& opt, std::vector<Finding>& out) {
    const auto& oh = *pe.optional;
    const std::int64_t ts = pe.coff.time_date_stamp;
    const std::int64_t now = opt.reference_time.value_or(
        std::chrono::duration_cast<std::chrono::seconds>(std::chrono::system_clock::now().time_since_epoch()).count());
    if (ts == 0) {
        out.push_back(indicator("TIMESTAMP_ZERO", Severity::Info, "Compile timestamp is zero",
                                "TimeDateStamp is 0. Some toolchains and build systems clear it for reproducible "
                                "builds; it can also be wiped to hide when a file was built."));
    } else if (ts > now + 86400) {
        out.push_back(indicator(
            "TIMESTAMP_IN_FUTURE", Severity::Low, "Compile timestamp lies in the future",
            "TimeDateStamp decodes to " + format_utc(ts) +
                ". Reproducible builds (e.g. MSVC /Brepro) store a hash in this field, which often decodes to a "
                "future date; otherwise the value was forged."));
    } else if (ts < kPeEraStart) {
        out.push_back(indicator(
            "TIMESTAMP_BEFORE_PE_ERA", Severity::Low, "Compile timestamp predates the PE format",
            "TimeDateStamp decodes to " + format_utc(ts) +
                ", before the PE format existed. The field is either a reproducible-build hash or forged. Note "
                "that some Delphi versions write a fixed 1992 timestamp."));
    }

    if (oh.checksum != 0 && pe.computed_checksum && oh.checksum != *pe.computed_checksum) {
        const bool driver = oh.subsystem == 1;
        out.push_back(indicator(
            "CHECKSUM_MISMATCH", driver ? Severity::Low : Severity::Info, "PE checksum does not match",
            "The stored checksum " + hex(oh.checksum, 8) + " differs from the computed value " +
                hex(*pe.computed_checksum, 8) +
                ". Windows only enforces the checksum for drivers and some system DLLs; a mismatch means the "
                "file was modified after linking (patching, resource editing, infection) or the linker did not "
                "update the field."));
    }

    // ASLR and DEP do not apply to EFI images.
    if (oh.subsystem < 10 || oh.subsystem > 13) {
        std::vector<std::string> missing;
        if ((oh.dll_characteristics & 0x0040U) == 0)
            missing.emplace_back("ASLR (DYNAMIC_BASE)");
        if ((oh.dll_characteristics & 0x0100U) == 0)
            missing.emplace_back("DEP (NX_COMPAT)");
        if (!missing.empty()) {
            std::string list;
            for (const auto& m : missing) {
                list += (list.empty() ? "" : ", ") + m;
            }
            out.push_back(
                indicator("MITIGATIONS_DISABLED", Severity::Info, "Exploit mitigations not enabled",
                          "The image does not opt in to: " + list +
                              ". This is a hardening weakness rather than a sign of malice and is common in old or "
                              "hand-built binaries."));
        }
    }

    if (oh.directory(DirectoryIndex::Tls).virtual_address != 0) {
        out.push_back(indicator(
            "TLS_DIRECTORY_PRESENT", Severity::Info, "TLS directory present",
            "The image has a Thread Local Storage directory. TLS callbacks run before the entry point, which "
            "malware uses for anti-debugging; many legitimate runtimes (e.g. MinGW, Rust, Delphi) also use TLS."));
    }
}

void file_level_indicators(const PeFile& pe, const AnalysisOptions& opt, std::vector<Finding>& out) {
    if (pe.overlay) {
        const auto& ov = *pe.overlay;
        const bool high = ov.size >= kMinEntropySample && ov.entropy >= opt.high_entropy_threshold;
        out.push_back(indicator(
            "OVERLAY_PRESENT", high ? Severity::Low : Severity::Info, "Data appended after the image (overlay)",
            std::to_string(ov.size) + " bytes start at offset " + hex(ov.offset) + " after the last section (entropy " +
                format_fixed(ov.entropy, 3) +
                "). The loader ignores overlay data. Installers and self-extracting archives store payloads "
                "there legitimately; droppers do the same."));
    }
    if (pe.security) {
        out.push_back(
            indicator("CERTIFICATE_TABLE_PRESENT", Severity::Info, "Authenticode certificate table present",
                      "The file carries " + std::to_string(pe.security->certificates.size()) + " WIN_CERTIFICATE entr" +
                          (pe.security->certificates.size() == 1 ? "y" : "ies") +
                          ". This tool reports signature metadata only and does NOT verify the signature or the "
                          "certificate chain; use signtool or osslsigncode for verification."));
    }
}

std::string describe_pe(const PeFile& pe) {
    if (!pe.is_pe) {
        return pe.has_pe_signature ? "PE image with damaged or unsupported optional header"
                                   : "MS-DOS executable (MZ), no PE header";
    }
    const auto& oh = *pe.optional;
    std::string kind;
    if (pe.is_dll()) {
        kind = "DLL";
    } else if (oh.subsystem == 1) {
        kind = "native executable / driver";
    } else {
        kind = "executable";
    }
    std::string type = std::string(pe.is_pe32_plus() ? "PE32+" : "PE32") + " " + kind + " (" +
                       subsystem_name(oh.subsystem) + "), " + machine_name(pe.coff.machine);
    if (oh.directory(DirectoryIndex::ClrRuntime).virtual_address != 0) {
        type += ", .NET assembly";
    }
    return type;
}

}  // namespace

std::string identify_non_pe(Bytes data) {
    auto starts_with = [&](std::initializer_list<std::uint8_t> magic) {
        return data.size() >= magic.size() && std::equal(magic.begin(), magic.end(), data.begin());
    };
    if (data.empty())
        return "Empty file";
    if (starts_with({0x7F, 'E', 'L', 'F'}))
        return "ELF binary (not a PE file)";
    if (starts_with({0xCF, 0xFA, 0xED, 0xFE}) || starts_with({0xCE, 0xFA, 0xED, 0xFE}))
        return "Mach-O binary (not a PE file)";
    if (starts_with({0xCA, 0xFE, 0xBA, 0xBE}))
        return "Mach-O universal binary or Java class (not a PE file)";
    if (starts_with({'%', 'P', 'D', 'F'}))
        return "PDF document (not a PE file)";
    if (starts_with({'P', 'K', 0x03, 0x04}))
        return "ZIP archive (not a PE file)";
    if (starts_with({0x1F, 0x8B}))
        return "gzip data (not a PE file)";
    if (starts_with({'M', 'Z'}))
        return "MS-DOS executable (MZ)";
    return "Unknown format (not a PE file)";
}

std::array<std::size_t, 4> count_by_severity(const std::vector<Finding>& findings) {
    std::array<std::size_t, 4> counts{};
    for (const auto& f : findings) {
        ++counts[static_cast<std::size_t>(f.severity)];
    }
    return counts;
}

std::vector<Finding> compute_indicators(const PeFile& pe, const AnalysisOptions& options) {
    std::vector<Finding> out;
    section_indicators(pe, options, out);
    if (pe.is_pe) {
        entry_point_indicators(pe, out);
        import_indicators(pe, out);
        header_indicators(pe, options, out);
    }
    file_level_indicators(pe, options, out);
    return out;
}

AnalysisReport analyze(Bytes data, std::string display_name, const AnalysisOptions& options) {
    AnalysisReport report;
    report.high_entropy_threshold = options.high_entropy_threshold;
    report.file.name = std::move(display_name);
    report.file.size = data.size();
    report.file.md5 = md5_hex(data);
    report.file.sha1 = sha1_hex(data);
    report.file.sha256 = sha256_hex(data);

    report.pe = parse_pe(data, options.limits);
    if (report.pe.has_pe_signature) {
        report.file.type = describe_pe(report.pe);
        report.file.architecture = machine_name(report.pe.coff.machine);
        if (report.pe.optional) {
            report.file.format = report.pe.is_pe32_plus() ? "PE32+" : "PE32";
        }
    } else if (report.pe.has_dos_header) {
        report.file.type = describe_pe(report.pe);
    } else {
        report.file.type = identify_non_pe(data);
    }

    report.findings = report.pe.findings;
    auto indicators = compute_indicators(report.pe, options);
    report.findings.insert(report.findings.end(), std::make_move_iterator(indicators.begin()),
                           std::make_move_iterator(indicators.end()));

    if (options.extract_strings) {
        report.strings = extract_strings(data, options.strings);
    }
    return report;
}

}  // namespace peparser
