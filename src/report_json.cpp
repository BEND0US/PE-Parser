// SPDX-License-Identifier: MIT
#include "peparser/json_writer.hpp"
#include "peparser/report.hpp"
#include "peparser/text.hpp"
#include "peparser/version.hpp"
#include "report_common.hpp"

namespace peparser {
namespace {

void write_string_array(JsonWriter& w, std::string_view name, const std::vector<std::string>& items) {
    w.key(name).begin_array();
    for (const auto& item : items) {
        w.value(item);
    }
    w.end_array();
}

void write_dos(JsonWriter& w, const DosHeader& d) {
    w.key("dos_header").begin_object();
    w.field("e_magic", d.e_magic).field("e_cblp", d.e_cblp).field("e_cp", d.e_cp).field("e_crlc", d.e_crlc);
    w.field("e_cparhdr", d.e_cparhdr).field("e_minalloc", d.e_minalloc).field("e_maxalloc", d.e_maxalloc);
    w.field("e_ss", d.e_ss).field("e_sp", d.e_sp).field("e_csum", d.e_csum).field("e_ip", d.e_ip);
    w.field("e_cs", d.e_cs).field("e_lfarlc", d.e_lfarlc).field("e_ovno", d.e_ovno);
    w.field("e_oemid", d.e_oemid).field("e_oeminfo", d.e_oeminfo).field("e_lfanew", d.e_lfanew);
    w.end_object();
}

void write_coff(JsonWriter& w, const CoffHeader& c) {
    w.key("coff_header").begin_object();
    w.field("machine", c.machine).field("machine_name", machine_name(c.machine));
    w.field("number_of_sections", c.number_of_sections);
    w.field("time_date_stamp", c.time_date_stamp);
    w.field("time_date_stamp_utc", c.time_date_stamp != 0 ? format_utc(c.time_date_stamp) : std::string());
    w.field("pointer_to_symbol_table", c.pointer_to_symbol_table);
    w.field("number_of_symbols", c.number_of_symbols);
    w.field("size_of_optional_header", c.size_of_optional_header);
    w.field("characteristics", c.characteristics);
    write_string_array(w, "characteristics_flags", coff_characteristic_flags(c.characteristics));
    w.end_object();
}

void write_optional(JsonWriter& w, const std::optional<OptionalHeader>& opt) {
    w.key("optional_header");
    if (!opt) {
        w.null();
        return;
    }
    const auto& o = *opt;
    w.begin_object();
    w.field("magic", o.magic).field("format", o.is_pe32_plus() ? "PE32+" : "PE32");
    w.field("linker_version", std::to_string(o.major_linker_version) + "." + std::to_string(o.minor_linker_version));
    w.field("size_of_code", o.size_of_code);
    w.field("size_of_initialized_data", o.size_of_initialized_data);
    w.field("size_of_uninitialized_data", o.size_of_uninitialized_data);
    w.field("address_of_entry_point", o.address_of_entry_point);
    w.field("base_of_code", o.base_of_code);
    w.key("base_of_data");
    if (o.base_of_data) {
        w.value(*o.base_of_data);
    } else {
        w.null();
    }
    w.field("image_base", o.image_base);
    w.field("section_alignment", o.section_alignment).field("file_alignment", o.file_alignment);
    w.field("os_version", std::to_string(o.major_os_version) + "." + std::to_string(o.minor_os_version));
    w.field("image_version", std::to_string(o.major_image_version) + "." + std::to_string(o.minor_image_version));
    w.field("subsystem_version",
            std::to_string(o.major_subsystem_version) + "." + std::to_string(o.minor_subsystem_version));
    w.field("win32_version_value", o.win32_version_value);
    w.field("size_of_image", o.size_of_image).field("size_of_headers", o.size_of_headers);
    w.field("checksum", o.checksum);
    w.field("subsystem", o.subsystem).field("subsystem_name", subsystem_name(o.subsystem));
    w.field("dll_characteristics", o.dll_characteristics);
    write_string_array(w, "dll_characteristics_flags", dll_characteristic_flags(o.dll_characteristics));
    w.field("size_of_stack_reserve", o.size_of_stack_reserve).field("size_of_stack_commit", o.size_of_stack_commit);
    w.field("size_of_heap_reserve", o.size_of_heap_reserve).field("size_of_heap_commit", o.size_of_heap_commit);
    w.field("loader_flags", o.loader_flags);
    w.field("number_of_rva_and_sizes", o.number_of_rva_and_sizes);
    w.key("data_directories").begin_array();
    for (std::size_t i = 0; i < o.data_directories.size(); ++i) {
        w.begin_object();
        w.field("index", static_cast<std::uint64_t>(i)).field("name", directory_name(i));
        w.field("virtual_address", o.data_directories[i].virtual_address).field("size", o.data_directories[i].size);
        w.end_object();
    }
    w.end_array();
    w.end_object();
}

void write_sections(JsonWriter& w, const PeFile& pe, double threshold) {
    w.key("sections").begin_array();
    for (const auto& s : pe.sections) {
        w.begin_object();
        w.field("name", s.name).field("raw_name", s.raw_name);
        w.field("virtual_address", s.virtual_address).field("virtual_size", s.virtual_size);
        w.field("pointer_to_raw_data", s.pointer_to_raw_data).field("size_of_raw_data", s.size_of_raw_data);
        w.field("characteristics", s.characteristics);
        write_string_array(w, "characteristics_flags", section_characteristic_flags(s.characteristics));
        w.field("permissions", section_permissions(s.characteristics));
        w.key("entropy").value(s.entropy, 4);
        w.field("entropy_sample_size", s.entropy_sample_size);
        w.field("high_entropy", s.entropy_sample_size > 0 && s.entropy >= threshold);
        w.end_object();
    }
    w.end_array();
}

void write_imports(JsonWriter& w, const PeFile& pe) {
    w.key("imports").begin_array();
    for (const auto& m : pe.imports) {
        w.begin_object();
        w.field("dll", m.dll_name);
        w.key("functions").begin_array();
        for (const auto& fn : m.functions) {
            w.begin_object();
            if (fn.ordinal) {
                w.key("name").null();
                w.field("ordinal", *fn.ordinal);
            } else {
                w.field("name", fn.name);
                w.key("ordinal").null();
                w.field("hint", fn.hint);
            }
            w.end_object();
        }
        w.end_array();
        w.end_object();
    }
    w.end_array();
}

void write_exports(JsonWriter& w, const PeFile& pe) {
    w.key("exports");
    if (!pe.exports) {
        w.null();
        return;
    }
    const auto& e = *pe.exports;
    w.begin_object();
    w.field("dll_name", e.dll_name).field("time_date_stamp", e.time_date_stamp);
    w.field("ordinal_base", e.ordinal_base);
    w.field("number_of_functions", e.number_of_functions).field("number_of_names", e.number_of_names);
    w.key("functions").begin_array();
    for (const auto& fn : e.functions) {
        w.begin_object();
        w.field("ordinal", fn.ordinal).field("rva", fn.rva);
        w.key("name");
        fn.name.empty() ? w.null() : w.value(fn.name);
        w.key("forwarder");
        fn.forwarder.empty() ? w.null() : w.value(fn.forwarder);
        w.end_object();
    }
    w.end_array();
    w.end_object();
}

void write_resources(JsonWriter& w, const PeFile& pe) {
    w.key("resources").begin_array();
    for (const auto& r : pe.resources) {
        w.begin_object();
        w.field("type", r.type).field("name", r.name).field("language", r.language);
        w.field("data_rva", r.data_rva).field("size", r.size).field("codepage", r.codepage);
        w.end_object();
    }
    w.end_array();
}

void write_debug(JsonWriter& w, const PeFile& pe) {
    w.key("debug").begin_array();
    for (const auto& d : pe.debug) {
        w.begin_object();
        w.field("type", d.type).field("type_name", debug_type_name(d.type));
        w.field("time_date_stamp", d.time_date_stamp);
        w.field("size_of_data", d.size_of_data);
        w.field("address_of_raw_data", d.address_of_raw_data).field("pointer_to_raw_data", d.pointer_to_raw_data);
        w.key("codeview");
        if (d.codeview) {
            w.begin_object();
            w.field("signature", d.codeview->signature).field("guid", d.codeview->guid);
            w.field("age", d.codeview->age).field("pdb_path", d.codeview->pdb_path);
            w.end_object();
        } else {
            w.null();
        }
        w.end_object();
    }
    w.end_array();
}

void write_signature(JsonWriter& w, const PeFile& pe) {
    w.key("signature");
    if (!pe.security) {
        w.null();
        return;
    }
    w.begin_object();
    w.field("file_offset", pe.security->file_offset).field("size", pe.security->size);
    w.field("verified", false);
    w.key("certificates").begin_array();
    for (const auto& c : pe.security->certificates) {
        w.begin_object();
        w.field("file_offset", c.file_offset).field("length", c.length);
        w.field("revision", c.revision).field("type", c.certificate_type);
        w.field("type_name", certificate_type_name(c.certificate_type));
        w.end_object();
    }
    w.end_array();
    w.end_object();
}

void write_pe(JsonWriter& w, const AnalysisReport& r) {
    const auto& pe = r.pe;
    w.key("pe").begin_object();
    w.field("is_pe", pe.is_pe).field("has_dos_header", pe.has_dos_header);
    w.field("has_pe_signature", pe.has_pe_signature);
    if (pe.has_dos_header) {
        write_dos(w, pe.dos);
    }
    if (pe.has_pe_signature) {
        write_coff(w, pe.coff);
        write_optional(w, pe.optional);
        write_sections(w, pe, r.high_entropy_threshold);
        write_imports(w, pe);
        write_exports(w, pe);
        write_resources(w, pe);
        write_debug(w, pe);
        write_signature(w, pe);
        w.key("overlay");
        if (pe.overlay) {
            w.begin_object();
            w.field("offset", pe.overlay->offset).field("size", pe.overlay->size);
            w.key("entropy").value(pe.overlay->entropy, 4);
            w.end_object();
        } else {
            w.null();
        }
        w.key("checksum").begin_object();
        w.field("stored", pe.optional ? pe.optional->checksum : 0U);
        w.key("computed");
        pe.computed_checksum ? w.value(*pe.computed_checksum) : w.null();
        w.end_object();
    }
    w.end_object();
}

}  // namespace

std::string render_json(const AnalysisReport& r) {
    JsonWriter w;
    w.begin_object();
    w.field("schema_version", detail::kSchemaVersion);
    w.key("tool").begin_object().field("name", "peparser").field("version", kVersionString).end_object();

    w.key("file").begin_object();
    w.field("name", r.file.name).field("size", r.file.size);
    w.field("md5", r.file.md5).field("sha1", r.file.sha1).field("sha256", r.file.sha256);
    w.field("type", r.file.type).field("format", r.file.format).field("architecture", r.file.architecture);
    w.end_object();

    write_pe(w, r);

    const auto counts = count_by_severity(r.findings);
    w.key("summary").begin_object();
    w.key("high_entropy_threshold").value(r.high_entropy_threshold, 2);
    w.field("sections", static_cast<std::uint64_t>(r.pe.sections.size()));
    w.field("imported_modules", static_cast<std::uint64_t>(r.pe.imports.size()));
    w.field("imported_functions", static_cast<std::uint64_t>(detail::total_imported_functions(r.pe)));
    w.field("exported_functions", static_cast<std::uint64_t>(r.pe.exports ? r.pe.exports->functions.size() : 0));
    w.field("resources", static_cast<std::uint64_t>(r.pe.resources.size()));
    w.field("findings_total", static_cast<std::uint64_t>(r.findings.size()));
    w.key("findings_by_severity").begin_object();
    for (std::size_t i = 0; i < counts.size(); ++i) {
        w.field(to_string(static_cast<Severity>(i)), static_cast<std::uint64_t>(counts[i]));
    }
    w.end_object();
    w.end_object();

    w.key("findings").begin_array();
    for (const auto& f : r.findings) {
        w.begin_object();
        w.field("id", f.id).field("severity", to_string(f.severity)).field("category", to_string(f.category));
        w.field("title", f.title).field("description", f.description);
        w.end_object();
    }
    w.end_array();

    if (r.strings) {
        w.key("strings").begin_object();
        w.field("limit_reached", r.strings->limit_reached);
        w.key("items").begin_array();
        for (const auto& s : r.strings->strings) {
            w.begin_object();
            w.field("offset", s.offset).field("encoding", to_string(s.encoding)).field("text", s.text);
            w.field("truncated", s.truncated);
            w.end_object();
        }
        w.end_array();
        w.end_object();
    }
    w.field("disclaimer", kIndicatorDisclaimer);
    w.end_object();
    std::string out = w.str();
    out.push_back('\n');
    return out;
}

}  // namespace peparser
