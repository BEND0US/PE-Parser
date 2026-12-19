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

/// Escapes untrusted text for Markdown: neutralises control characters and
/// every character that could start formatting, links, HTML or table cells.
std::string md(const std::string& s) {
    const std::string display = escape_display(s);
    std::string out;
    out.reserve(display.size());
    for (const char c : display) {
        switch (c) {
            case '\\':
            case '`':
            case '*':
            case '_':
            case '[':
            case ']':
            case '<':
            case '>':
            case '|':
            case '~':
            case '#':
            case '!':
                out.push_back('\\');
                out.push_back(c);
                break;
            default:
                out.push_back(c);
        }
    }
    return out.empty() ? "-" : out;
}

void table(std::ostream& out, const std::vector<std::string>& header,
           const std::vector<std::vector<std::string>>& rows) {
    out << '|';
    for (const auto& h : header) out << ' ' << h << " |";
    out << "\n|";
    for (std::size_t i = 0; i < header.size(); ++i) out << " --- |";
    out << '\n';
    for (const auto& row : rows) {
        out << '|';
        for (const auto& cell : row) out << ' ' << cell << " |";
        out << '\n';
    }
    out << '\n';
}

void render_headers(std::ostream& out, const PeFile& pe) {
    const auto& c = pe.coff;
    out << "## PE Headers\n\n### DOS Header\n\n";
    table(out, {"Field", "Value"},
          {{"e_magic", "`" + hex(pe.dos.e_magic, 4) + "`"}, {"e_lfanew", "`" + hex(pe.dos.e_lfanew) + "`"}});
    if (!pe.has_pe_signature) {
        return;
    }
    out << "### COFF Header\n\n";
    table(out, {"Field", "Value"},
          {{"Machine", "`" + hex(c.machine, 4) + "` " + machine_name(c.machine)},
           {"NumberOfSections", std::to_string(c.number_of_sections)},
           {"TimeDateStamp", detail::timestamp_label(c.time_date_stamp)},
           {"SizeOfOptionalHeader", std::to_string(c.size_of_optional_header)},
           {"Characteristics",
            "`" + hex(c.characteristics, 4) + "` " + join_flags(coff_characteristic_flags(c.characteristics), ", ")}});
    if (!pe.optional) {
        return;
    }
    const auto& o = *pe.optional;
    std::string checksum = "`" + hex(o.checksum, 8) + "`";
    if (pe.computed_checksum) {
        checksum += " (computed `" + hex(*pe.computed_checksum, 8) + "`)";
    }
    out << "### Optional Header\n\n";
    std::vector<std::vector<std::string>> rows = {
        {"Magic", "`" + hex(o.magic, 4) + "` " + (o.is_pe32_plus() ? "PE32+" : "PE32")},
        {"LinkerVersion", std::to_string(o.major_linker_version) + "." + std::to_string(o.minor_linker_version)},
        {"AddressOfEntryPoint", "`" + hex(o.address_of_entry_point, 8) + "`"},
        {"ImageBase", "`" + hex(o.image_base, o.is_pe32_plus() ? 16 : 8) + "`"},
        {"SectionAlignment / FileAlignment", "`" + hex(o.section_alignment) + "` / `" + hex(o.file_alignment) + "`"},
        {"SizeOfImage", "`" + hex(o.size_of_image) + "`"},
        {"SizeOfHeaders", "`" + hex(o.size_of_headers) + "`"},
        {"CheckSum", checksum},
        {"Subsystem", subsystem_name(o.subsystem)},
        {"OS / Subsystem version", std::to_string(o.major_os_version) + "." + std::to_string(o.minor_os_version) +
                                       " / " + std::to_string(o.major_subsystem_version) + "." +
                                       std::to_string(o.minor_subsystem_version)},
        {"DllCharacteristics", "`" + hex(o.dll_characteristics, 4) + "` " +
                                   join_flags(dll_characteristic_flags(o.dll_characteristics), ", ")},
        {"NumberOfRvaAndSizes", std::to_string(o.number_of_rva_and_sizes)}};
    table(out, {"Field", "Value"}, rows);

    out << "### Data Directories\n\n";
    rows.clear();
    for (std::size_t i = 0; i < o.data_directories.size(); ++i) {
        const auto& d = o.data_directories[i];
        if (d.virtual_address != 0 || d.size != 0) {
            const bool file_offset = i == static_cast<std::size_t>(DirectoryIndex::Security);
            rows.push_back({std::to_string(i), directory_name(i),
                            "`" + hex(d.virtual_address, 8) + "`" + (file_offset ? " (file offset)" : ""),
                            hex(d.size)});
        }
    }
    if (rows.empty()) {
        out << "_None._\n\n";
    } else {
        table(out, {"#", "Directory", "RVA", "Size"}, rows);
    }
}

void render_sections(std::ostream& out, const AnalysisReport& r) {
    out << "## Sections\n\n";
    if (r.pe.sections.empty()) {
        out << "_None._\n\n";
        return;
    }
    std::vector<std::vector<std::string>> rows;
    for (std::size_t i = 0; i < r.pe.sections.size(); ++i) {
        const auto& s = r.pe.sections[i];
        std::string entropy = s.entropy_sample_size ? format_fixed(s.entropy, 3) : "-";
        if (s.entropy_sample_size && s.entropy >= r.high_entropy_threshold) {
            entropy = "**" + entropy + "**";
        }
        rows.push_back({std::to_string(i + 1), md(s.name), "`" + hex(s.virtual_address, 8) + "`", hex(s.virtual_size),
                        "`" + hex(s.pointer_to_raw_data, 8) + "`", hex(s.size_of_raw_data), entropy,
                        "`" + section_permissions(s.characteristics) + "`",
                        join_flags(section_characteristic_flags(s.characteristics), ", ")});
    }
    table(out, {"#", "Name", "VirtAddr", "VirtSize", "RawPtr", "RawSize", "Entropy", "Perm", "Characteristics"}, rows);
}

void render_imports_exports(std::ostream& out, const PeFile& pe) {
    out << "## Imports\n\n";
    if (pe.imports.empty()) {
        out << "_None._\n\n";
    } else {
        out << pe.imports.size() << " modules, " << detail::total_imported_functions(pe) << " functions.\n\n";
        for (const auto& m : pe.imports) {
            std::string list;
            for (const auto& fn : m.functions) {
                list += (list.empty() ? "" : ", ") + md(detail::import_label(fn));
            }
            out << "- **" << md(m.dll_name) << "** (" << m.functions.size() << "): " << (list.empty() ? "-" : list)
                << '\n';
        }
        out << '\n';
    }

    out << "## Exports\n\n";
    if (!pe.exports) {
        out << "_None._\n\n";
        return;
    }
    const auto& e = *pe.exports;
    out << "DLL name: " << md(e.dll_name) << ", ordinal base " << e.ordinal_base << ", " << e.number_of_functions
        << " functions, " << e.number_of_names << " names.\n\n";
    std::vector<std::vector<std::string>> rows;
    for (const auto& fn : e.functions) {
        rows.push_back({std::to_string(fn.ordinal), "`" + hex(fn.rva, 8) + "`", md(fn.name), md(fn.forwarder)});
    }
    table(out, {"Ordinal", "RVA", "Name", "Forwarder"}, rows);
}

void render_metadata(std::ostream& out, const PeFile& pe) {
    out << "## Resources\n\n";
    if (pe.resources.empty()) {
        out << "_None._\n\n";
    } else {
        std::vector<std::vector<std::string>> rows;
        for (const auto& res : pe.resources) {
            rows.push_back({md(res.type), md(res.name), md(res.language), "`" + hex(res.data_rva, 8) + "`",
                            group_digits(res.size), std::to_string(res.codepage)});
        }
        table(out, {"Type", "Name", "Language", "RVA", "Size", "Codepage"}, rows);
    }

    out << "## Debug Directory\n\n";
    if (pe.debug.empty()) {
        out << "_None._\n\n";
    } else {
        std::vector<std::vector<std::string>> rows;
        for (const auto& d : pe.debug) {
            std::string detail = "-";
            if (d.codeview) {
                detail = md(d.codeview->signature) + " GUID `" + d.codeview->guid + "` age " +
                         std::to_string(d.codeview->age) + ", PDB " + md(d.codeview->pdb_path);
            }
            rows.push_back({debug_type_name(d.type), group_digits(d.size_of_data),
                            detail::timestamp_label(d.time_date_stamp), detail});
        }
        table(out, {"Type", "Size", "Timestamp", "Details"}, rows);
    }

    out << "## Digital Signature\n\n";
    if (!pe.security) {
        out << "No certificate table.\n\n";
    } else {
        out << "Certificate table at offset `" << hex(pe.security->file_offset) << "`, "
            << group_digits(pe.security->size) << " bytes. **Metadata only; the signature was not verified.**\n\n";
        std::vector<std::vector<std::string>> rows;
        for (const auto& c : pe.security->certificates) {
            rows.push_back({"`" + hex(c.file_offset) + "`", certificate_type_name(c.certificate_type),
                            "`" + hex(c.revision, 4) + "`", group_digits(c.length)});
        }
        table(out, {"Offset", "Type", "Revision", "Length"}, rows);
    }

    out << "## Overlay\n\n";
    if (!pe.overlay) {
        out << "No data after the last section.\n\n";
    } else {
        out << group_digits(pe.overlay->size) << " bytes at offset `" << hex(pe.overlay->offset) << "`, entropy "
            << format_fixed(pe.overlay->entropy, 3) << ".\n\n";
    }
}

void render_findings(std::ostream& out, const AnalysisReport& r) {
    const auto counts = count_by_severity(r.findings);
    out << "## Findings\n\n";
    out << "> " << kIndicatorDisclaimer << "\n\n";
    out << "**" << r.findings.size() << "** findings: " << counts[3] << " high, " << counts[2] << " medium, "
        << counts[1] << " low, " << counts[0] << " info.\n\n";
    if (r.findings.empty()) {
        return;
    }
    std::vector<const Finding*> sorted;
    for (const auto& f : r.findings) sorted.push_back(&f);
    std::stable_sort(sorted.begin(), sorted.end(),
                     [](const Finding* a, const Finding* b) { return a->severity > b->severity; });
    std::vector<std::vector<std::string>> rows;
    for (const auto* f : sorted) {
        rows.push_back({to_string(f->severity), to_string(f->category), "`" + f->id + "`",
                        "**" + md(f->title) + "** " + md(f->description)});
    }
    table(out, {"Severity", "Category", "ID", "Description"}, rows);
}

void render_strings(std::ostream& out, const StringScanResult& s) {
    out << "## Strings\n\n" << s.strings.size() << " strings" << (s.limit_reached ? " (limit reached)" : "") << ".\n\n";
    std::vector<std::vector<std::string>> rows;
    for (const auto& str : s.strings) {
        rows.push_back(
            {"`" + hex(str.offset, 8) + "`", to_string(str.encoding), md(str.text) + (str.truncated ? " …" : "")});
    }
    if (!rows.empty()) {
        table(out, {"Offset", "Encoding", "Text"}, rows);
    }
}

}  // namespace

std::string render_markdown(const AnalysisReport& r) {
    std::ostringstream out;
    out << "# PE Analysis Report: " << md(r.file.name) << "\n\n";
    out << "_Generated by PE Parser " << kVersionString << ". Static analysis only; the file was never executed._\n\n";
    out << "## File Information\n\n";
    std::vector<std::vector<std::string>> rows = {
        {"Name", md(r.file.name)}, {"Size", group_digits(r.file.size) + " bytes"}, {"Type", md(r.file.type)}};
    if (!r.file.format.empty())
        rows.push_back({"Format", r.file.format});
    if (!r.file.architecture.empty())
        rows.push_back({"Architecture", r.file.architecture});
    rows.push_back({"MD5", "`" + r.file.md5 + "`"});
    rows.push_back({"SHA-1", "`" + r.file.sha1 + "`"});
    rows.push_back({"SHA-256", "`" + r.file.sha256 + "`"});
    table(out, {"Property", "Value"}, rows);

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
