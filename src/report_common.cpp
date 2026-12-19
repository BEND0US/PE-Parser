// SPDX-License-Identifier: MIT
#include "report_common.hpp"

#include "peparser/report.hpp"
#include "peparser/text.hpp"

namespace peparser {

std::optional<ReportFormat> parse_report_format(std::string_view name) {
    if (name == "text" || name == "txt")
        return ReportFormat::Text;
    if (name == "json")
        return ReportFormat::Json;
    if (name == "markdown" || name == "md")
        return ReportFormat::Markdown;
    return std::nullopt;
}

std::string render(const AnalysisReport& report, ReportFormat format) {
    switch (format) {
        case ReportFormat::Json:
            return render_json(report);
        case ReportFormat::Markdown:
            return render_markdown(report);
        case ReportFormat::Text:
            break;
    }
    return render_text(report);
}

namespace detail {

std::string group_digits(std::uint64_t value) {
    std::string digits = std::to_string(value);
    std::string out;
    const std::size_t lead = digits.size() % 3;
    for (std::size_t i = 0; i < digits.size(); ++i) {
        if (i != 0 && i >= lead && (i - lead) % 3 == 0) {
            out.push_back(',');
        }
        out.push_back(digits[i]);
    }
    return out;
}

std::string join_flags(const std::vector<std::string>& flags, const char* separator) {
    if (flags.empty()) {
        return "-";
    }
    std::string out;
    for (const auto& f : flags) {
        if (!out.empty()) {
            out += separator;
        }
        out += f;
    }
    return out;
}

std::size_t total_imported_functions(const PeFile& pe) {
    std::size_t total = 0;
    for (const auto& m : pe.imports) {
        total += m.functions.size();
    }
    return total;
}

std::string import_label(const ImportedFunction& fn) {
    if (fn.ordinal) {
        return "#" + std::to_string(*fn.ordinal);
    }
    return fn.name;
}

std::string timestamp_label(std::uint32_t value) {
    if (value == 0) {
        return "0x00000000 (not set)";
    }
    return hex(value, 8) + " (" + format_utc(value) + ")";
}

}  // namespace detail
}  // namespace peparser
