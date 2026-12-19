// SPDX-License-Identifier: MIT
#pragma once

#include <optional>
#include <string>
#include <string_view>

#include "peparser/analysis.hpp"

namespace peparser {

enum class ReportFormat { Text, Json, Markdown };

[[nodiscard]] std::optional<ReportFormat> parse_report_format(std::string_view name);

/// Human-readable terminal report. All file-derived strings are escaped so
/// that control sequences in the analysed file cannot affect the terminal.
[[nodiscard]] std::string render_text(const AnalysisReport& report);

/// Machine-readable JSON report (schema documented in docs/report-format.md).
[[nodiscard]] std::string render_json(const AnalysisReport& report);

/// GitHub-flavoured Markdown report.
[[nodiscard]] std::string render_markdown(const AnalysisReport& report);

[[nodiscard]] std::string render(const AnalysisReport& report, ReportFormat format);

}  // namespace peparser
