// SPDX-License-Identifier: MIT
#include <algorithm>
#include <sstream>

#include "peparser/report.hpp"
#include "peparser/text.hpp"
#include "peparser/version.hpp"
#include "report_common.hpp"

namespace peparser {
namespace {

using detail::group_digits;
using detail::join_flags;

std::size_t display_width(const std::string& s) {
    // Counts UTF-8 code points; good enough for column alignment.
    return static_cast<std::size_t>(
        std::count_if(s.begin(), s.end(), [](char c) { return (static_cast<unsigned char>(c) & 0xC0U) != 0x80U; }));
}

class TextTable {
public:
    explicit TextTable(std::vector<std::string> header) : header_(std::move(header)) {}
    void add(std::vector<std::string> row) { rows_.push_back(std::move(row)); }

    void render(std::ostream& out, const std::string& indent = "  ") const {
        std::vector<std::size_t> widths(header_.size(), 0);
        auto measure = [&](const std::vector<std::string>& row) {
            for (std::size_t i = 0; i < row.size() && i < widths.size(); ++i) {
                widths[i] = std::max(widths[i], display_width(row[i]));
            }
        };
        measure(header_);
        for (const auto& r : rows_) {
            measure(r);
        }
        auto line = [&](const std::vector<std::string>& row) {
            std::string text = indent;
            for (std::size_t i = 0; i < row.size() && i < widths.size(); ++i) {
                text += row[i];
                if (i + 1 < row.size()) {
                    text.append(widths[i] - display_width(row[i]) + 2, ' ');
                }
            }
            out << text << '\n';
        };
        line(header_);
        std::vector<std::string> rule;
        for (const auto w : widths) {
            rule.emplace_back(w, '-');
        }
        line(rule);
        for (const auto& r : rows_) {
            line(r);
        }
    }

private:
    std::vector<std::string> header_;
    std::vector<std::vector<std::string>> rows_;
};

void heading(std::ostream& out, const std::string& title) {
    out << '\n' << title << '\n' << std::string(title.size(), '=') << '\n';
}

void kv(std::ostream& out, const std::string& key, const std::string& value) {
    out << "  " << key;
    if (key.size() < 28) {
        out << std::string(28 - key.size(), ' ');
    } else {
        out << ' ';
    }
    out << value << '\n';
}

std::string safe(const std::string& s) {
    return escape_display(s);
}

void render_headers(std::ostream& out, const PeFile& pe) {
    heading(out, "DOS HEADER");
    kv(out, "e_magic", hex(pe.dos.e_magic, 4) + " (MZ)");
    kv(out, "e_lfanew", hex(pe.dos.e_lfanew));
    if (!pe.has_pe_signature) {
        return;
    }
    const auto& c = pe.coff;
    heading(out, "COFF HEADER");
    kv(out, "Machine", hex(c.machine, 4) + "  " + machine_name(c.machine));
    kv(out, "NumberOfSections", std::to_string(c.number_of_sections));
    kv(out, "TimeDateStamp", detail::timestamp_label(c.time_date_stamp));
    kv(out, "PointerToSymbolTable", hex(c.pointer_to_symbol_table));
    kv(out, "NumberOfSymbols", std::to_string(c.number_of_symbols));
    kv(out, "SizeOfOptionalHeader", std::to_string(c.size_of_optional_header));
    kv(out, "Characteristics",
       hex(c.characteristics, 4) + "  " + join_flags(coff_characteristic_flags(c.characteristics)));

    if (!pe.optional) {
        return;
    }
    const auto& o = *pe.optional;
    heading(out, "OPTIONAL HEADER");
    kv(out, "Magic", hex(o.magic, 4) + (o.is_pe32_plus() ? "  PE32+" : "  PE32"));
    kv(out, "LinkerVersion", std::to_string(o.major_linker_version) + "." + std::to_string(o.minor_linker_version));
    kv(out, "SizeOfCode", hex(o.size_of_code));
    kv(out, "SizeOfInitializedData", hex(o.size_of_initialized_data));
    kv(out, "SizeOfUninitializedData", hex(o.size_of_uninitialized_data));
    kv(out, "AddressOfEntryPoint", hex(o.address_of_entry_point, 8));
    kv(out, "BaseOfCode", hex(o.base_of_code, 8));
    if (o.base_of_data) {
        kv(out, "BaseOfData", hex(*o.base_of_data, 8));
    }
    kv(out, "ImageBase", hex(o.image_base, o.is_pe32_plus() ? 16 : 8));
    kv(out, "SectionAlignment", hex(o.section_alignment));
    kv(out, "FileAlignment", hex(o.file_alignment));
    kv(out, "OperatingSystemVersion", std::to_string(o.major_os_version) + "." + std::to_string(o.minor_os_version));
    kv(out, "ImageVersion", std::to_string(o.major_image_version) + "." + std::to_string(o.minor_image_version));
    kv(out, "SubsystemVersion",
       std::to_string(o.major_subsystem_version) + "." + std::to_string(o.minor_subsystem_version));
    kv(out, "Win32VersionValue", hex(o.win32_version_value));
    kv(out, "SizeOfImage", hex(o.size_of_image));
    kv(out, "SizeOfHeaders", hex(o.size_of_headers));
    std::string checksum = hex(o.checksum, 8);
    if (pe.computed_checksum) {
        checksum += "  (computed " + hex(*pe.computed_checksum, 8) + ")";
    }
    kv(out, "CheckSum", checksum);
    kv(out, "Subsystem", std::to_string(o.subsystem) + "  " + subsystem_name(o.subsystem));
    kv(out, "DllCharacteristics",
       hex(o.dll_characteristics, 4) + "  " + join_flags(dll_characteristic_flags(o.dll_characteristics)));
    kv(out, "SizeOfStackReserve", hex(o.size_of_stack_reserve));
    kv(out, "SizeOfStackCommit", hex(o.size_of_stack_commit));
    kv(out, "SizeOfHeapReserve", hex(o.size_of_heap_reserve));
    kv(out, "SizeOfHeapCommit", hex(o.size_of_heap_commit));
    kv(out, "LoaderFlags", hex(o.loader_flags));
    kv(out, "NumberOfRvaAndSizes", std::to_string(o.number_of_rva_and_sizes));

    heading(out, "DATA DIRECTORIES");
    TextTable t({"#", "Name", "RVA", "Size"});
    for (std::size_t i = 0; i < o.data_directories.size(); ++i) {
        const auto& d = o.data_directories[i];
        if (d.virtual_address == 0 && d.size == 0) {
            continue;
        }
        const bool file_offset = i == static_cast<std::size_t>(DirectoryIndex::Security);
        t.add({std::to_string(i), directory_name(i), hex(d.virtual_address, 8) + (file_offset ? " (file offset)" : ""),
               hex(d.size)});
    }
    t.render(out);
}

void render_sections(std::ostream& out, const AnalysisReport& r) {
    heading(out, "SECTIONS (" + std::to_string(r.pe.sections.size()) + ")");
    if (r.pe.sections.empty()) {
        out << "  (none)\n";
        return;
    }
    TextTable t({"#", "Name", "VirtAddr", "VirtSize", "RawPtr", "RawSize", "Entropy", "Perm", "Characteristics"});
    for (std::size_t i = 0; i < r.pe.sections.size(); ++i) {
        const auto& s = r.pe.sections[i];
        std::string entropy = s.entropy_sample_size ? format_fixed(s.entropy, 3) : "-";
        if (s.entropy_sample_size && s.entropy >= r.high_entropy_threshold) {
            entropy += " !";
        }
        t.add({std::to_string(i + 1), safe(s.name), hex(s.virtual_address, 8), hex(s.virtual_size),
               hex(s.pointer_to_raw_data, 8), hex(s.size_of_raw_data), entropy, section_permissions(s.characteristics),
               hex(s.characteristics, 8)});
    }
    t.render(out);
    out << "  ('!' marks entropy >= " << format_fixed(r.high_entropy_threshold, 2) << ")\n";
}

void render_imports_exports(std::ostream& out, const PeFile& pe) {
    heading(out, "IMPORTS (" + std::to_string(pe.imports.size()) + " modules, " +
                     std::to_string(detail::total_imported_functions(pe)) + " functions)");
    if (pe.imports.empty()) {
        out << "  (none)\n";
    }
    for (const auto& m : pe.imports) {
        out << "  " << safe(m.dll_name) << "  [" << m.functions.size() << "]\n";
        for (const auto& fn : m.functions) {
            out << "      " << safe(detail::import_label(fn));
            if (!fn.ordinal) {
                out << "  (hint " << fn.hint << ")";
            }
            out << '\n';
        }
    }

    heading(out, "EXPORTS");
    if (!pe.exports) {
        out << "  (none)\n";
        return;
    }
    const auto& e = *pe.exports;
    kv(out, "DLL name", safe(e.dll_name));
    kv(out, "TimeDateStamp", detail::timestamp_label(e.time_date_stamp));
    kv(out, "OrdinalBase", std::to_string(e.ordinal_base));
    kv(out, "Functions / Names", std::to_string(e.number_of_functions) + " / " + std::to_string(e.number_of_names));
    TextTable t({"Ordinal", "RVA", "Name", "Forwarder"});
    for (const auto& fn : e.functions) {
        t.add({std::to_string(fn.ordinal), hex(fn.rva, 8), fn.name.empty() ? "-" : safe(fn.name),
               fn.forwarder.empty() ? "-" : safe(fn.forwarder)});
    }
    out << '\n';
    t.render(out);
}

void render_metadata(std::ostream& out, const PeFile& pe) {
    heading(out, "RESOURCES (" + std::to_string(pe.resources.size()) + ")");
    if (pe.resources.empty()) {
        out << "  (none)\n";
    } else {
        TextTable t({"Type", "Name", "Language", "RVA", "Size", "Codepage"});
        for (const auto& res : pe.resources) {
            t.add({safe(res.type), safe(res.name), safe(res.language), hex(res.data_rva, 8), std::to_string(res.size),
                   std::to_string(res.codepage)});
        }
        t.render(out);
    }

    heading(out, "DEBUG DIRECTORY (" + std::to_string(pe.debug.size()) + ")");
    if (pe.debug.empty()) {
        out << "  (none)\n";
    }
    for (const auto& d : pe.debug) {
        out << "  " << debug_type_name(d.type) << "  size " << d.size_of_data << "  timestamp "
            << detail::timestamp_label(d.time_date_stamp) << '\n';
        if (d.codeview) {
            out << "      " << safe(d.codeview->signature) << "  GUID " << d.codeview->guid << "  age "
                << d.codeview->age << '\n';
            out << "      PDB: " << safe(d.codeview->pdb_path) << '\n';
        }
    }

    heading(out, "DIGITAL SIGNATURE");
    if (!pe.security) {
        out << "  No certificate table.\n";
    } else {
        kv(out, "Certificate table",
           "offset " + hex(pe.security->file_offset) + ", " + group_digits(pe.security->size) + " bytes");
        for (const auto& c : pe.security->certificates) {
            kv(out, "  WIN_CERTIFICATE",
               certificate_type_name(c.certificate_type) + ", revision " + hex(c.revision, 4) + ", " +
                   group_digits(c.length) + " bytes");
        }
        out << "  Note: signature metadata only; the signature was NOT verified.\n";
    }

    heading(out, "OVERLAY");
    if (!pe.overlay) {
        out << "  No data after the last section.\n";
    } else {
        kv(out, "Offset", hex(pe.overlay->offset));
        kv(out, "Size", group_digits(pe.overlay->size) + " bytes");
        kv(out, "Entropy", format_fixed(pe.overlay->entropy, 3));
    }
}

void wrap(std::ostream& out, const std::string& text, const std::string& indent, std::size_t width = 100) {
    std::istringstream words(text);
    std::string word;
    std::string line;
    while (words >> word) {
        if (!line.empty() && display_width(line) + 1 + display_width(word) > width) {
            out << indent << line << '\n';
            line.clear();
        }
        line += (line.empty() ? "" : " ") + word;
    }
    if (!line.empty()) {
        out << indent << line << '\n';
    }
}

void render_findings(std::ostream& out, const AnalysisReport& r) {
    const auto counts = count_by_severity(r.findings);
    heading(out, "FINDINGS (" + std::to_string(r.findings.size()) + ": " + std::to_string(counts[3]) + " high, " +
                     std::to_string(counts[2]) + " medium, " + std::to_string(counts[1]) + " low, " +
                     std::to_string(counts[0]) + " info)");
    if (r.findings.empty()) {
        out << "  No structural problems or indicators found.\n";
    }
    // Most severe first, stable within a severity level.
    std::vector<const Finding*> sorted;
    for (const auto& f : r.findings) {
        sorted.push_back(&f);
    }
    std::stable_sort(sorted.begin(), sorted.end(),
                     [](const Finding* a, const Finding* b) { return a->severity > b->severity; });
    for (const auto* f : sorted) {
        std::string sev = to_string(f->severity);
        std::transform(sev.begin(), sev.end(), sev.begin(), [](char c) { return static_cast<char>(c - 32); });
        out << "  [" << sev << "] " << f->id << " (" << to_string(f->category) << ")\n";
        wrap(out, safe(f->title), "      ");
        wrap(out, safe(f->description), "      ");
    }
    out << '\n';
    wrap(out, std::string("Note: ") + kIndicatorDisclaimer, "  ");
}

void render_strings(std::ostream& out, const StringScanResult& s) {
    heading(out, "STRINGS (" + std::to_string(s.strings.size()) + (s.limit_reached ? ", limit reached" : "") + ")");
    for (const auto& str : s.strings) {
        out << "  " << hex(str.offset, 8) << "  " << (str.encoding == StringEncoding::Ascii ? "A" : "U") << "  "
            << safe(str.text) << (str.truncated ? " [...]" : "") << '\n';
    }
}

}  // namespace

std::string render_text(const AnalysisReport& r) {
    std::ostringstream out;
    const std::string title = std::string("PE Parser ") + kVersionString + " - static analysis report";
    out << title << '\n' << std::string(title.size(), '=') << '\n';

    heading(out, "FILE INFORMATION");
    kv(out, "Name", safe(r.file.name));
    kv(out, "Size", group_digits(r.file.size) + " bytes");
    kv(out, "Type", r.file.type);
    if (!r.file.format.empty()) {
        kv(out, "Format", r.file.format);
    }
    if (!r.file.architecture.empty()) {
        kv(out, "Architecture", r.file.architecture);
    }
    kv(out, "MD5", r.file.md5);
    kv(out, "SHA-1", r.file.sha1);
    kv(out, "SHA-256", r.file.sha256);

    if (r.pe.has_dos_header) {
        render_headers(out, r.pe);
    }
    if (r.pe.has_pe_signature) {
        render_sections(out, r);
        render_imports_exports(out, r.pe);
        render_metadata(out, r.pe);
    }
    render_findings(out, r);
    if (r.strings) {
        render_strings(out, *r.strings);
    }
    return out.str();
}

}  // namespace peparser
