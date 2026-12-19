// SPDX-License-Identifier: MIT
//
// Text helpers. Every string taken from an analysed file is attacker
// controlled: it may contain invalid UTF-8, terminal escape sequences or
// Unicode bidirectional overrides. These helpers make such data safe to
// embed in JSON, Markdown and terminal output.
#pragma once

#include <cstdint>
#include <string>
#include <string_view>

#include "peparser/binary.hpp"

namespace peparser {

/// Replaces every invalid UTF-8 sequence with U+FFFD. The result is always
/// well-formed UTF-8 (overlong forms and surrogates are rejected).
[[nodiscard]] std::string sanitize_utf8(std::string_view input);

/// Converts UTF-16LE bytes to UTF-8. Unpaired surrogates become U+FFFD.
/// A trailing odd byte is ignored.
[[nodiscard]] std::string utf16le_to_utf8(Bytes data);

/// Makes untrusted text safe for display in a terminal or Markdown file:
/// sanitizes UTF-8, then replaces C0/C1 control characters, DEL and Unicode
/// bidirectional formatting characters with visible escapes such as
/// "\x1b" or "\u{202e}".
[[nodiscard]] std::string escape_display(std::string_view input);

/// Formats `value` as "0x" followed by at least `min_digits` uppercase hex digits.
[[nodiscard]] std::string hex(std::uint64_t value, int min_digits = 0);

/// Formats a Unix timestamp as "YYYY-MM-DD HH:MM:SS UTC" without depending on
/// the platform's (non thread-safe) gmtime.
[[nodiscard]] std::string format_utc(std::int64_t unix_seconds);

/// Formats a double with a fixed number of decimals, independent of locale.
[[nodiscard]] std::string format_fixed(double value, int decimals);

}  // namespace peparser
