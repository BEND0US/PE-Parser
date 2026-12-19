// SPDX-License-Identifier: MIT
//
// High-level static analysis: file identification, PE parsing, heuristic
// indicators and optional string extraction combined into one report model.
//
// Indicators are explainable observations, never a verdict. Many legitimate
// programs (installers, packed commercial software, DRM, games) trigger them.
#pragma once

#include <array>
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

#include "peparser/binary.hpp"
#include "peparser/pe_parser.hpp"
#include "peparser/pe_types.hpp"
#include "peparser/strings.hpp"

namespace peparser {

struct FileInfo {
    std::string name;
    std::uint64_t size = 0;
    std::string md5;
    std::string sha1;
    std::string sha256;
    std::string type;          ///< Human readable, e.g. "PE32+ executable (DLL), x86-64 (AMD64)".
    std::string format;        ///< "PE32", "PE32+" or empty when not a PE file.
    std::string architecture;  ///< Machine name, empty when not a PE file.
};

struct AnalysisOptions {
    double high_entropy_threshold = 7.2;  ///< Bits per byte.
    bool extract_strings = false;
    StringOptions strings;
    ParseLimits limits;
    /// Reference "now" for timestamp checks (Unix seconds). Defaults to the
    /// system clock; tests pin it for reproducibility.
    std::optional<std::int64_t> reference_time;
};

struct AnalysisReport {
    FileInfo file;
    PeFile pe;
    std::vector<Finding> findings;  ///< Structural findings followed by indicators.
    std::optional<StringScanResult> strings;
    double high_entropy_threshold = 7.2;
};

[[nodiscard]] AnalysisReport analyze(Bytes data, std::string display_name, const AnalysisOptions& options = {});

/// Heuristic indicators for an already parsed file. Exposed for testing.
[[nodiscard]] std::vector<Finding> compute_indicators(const PeFile& pe, const AnalysisOptions& options);

/// Describes a file that is not a PE image ("ELF", "PDF document", ...).
[[nodiscard]] std::string identify_non_pe(Bytes data);

/// Number of findings per severity, indexed by Severity.
[[nodiscard]] std::array<std::size_t, 4> count_by_severity(const std::vector<Finding>& findings);

inline constexpr const char* kIndicatorDisclaimer =
    "Indicators are heuristic observations about file structure. They are not a malware verdict: legitimate "
    "software (packers, installers, DRM, obfuscated commercial code) can trigger them, and malicious files can "
    "trigger none.";

}  // namespace peparser
