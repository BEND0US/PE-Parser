// SPDX-License-Identifier: MIT
#include "peparser/text.hpp"

#include <array>
#include <cmath>
#include <cstdio>
#include <optional>

namespace peparser {
namespace {

constexpr char32_t kReplacement = 0xFFFD;

void append_utf8(std::string& out, char32_t cp) {
    if (cp < 0x80) {
        out.push_back(static_cast<char>(cp));
    } else if (cp < 0x800) {
        out.push_back(static_cast<char>(0xC0U | (cp >> 6U)));
        out.push_back(static_cast<char>(0x80U | (cp & 0x3FU)));
    } else if (cp < 0x10000) {
        out.push_back(static_cast<char>(0xE0U | (cp >> 12U)));
        out.push_back(static_cast<char>(0x80U | ((cp >> 6U) & 0x3FU)));
        out.push_back(static_cast<char>(0x80U | (cp & 0x3FU)));
    } else {
        out.push_back(static_cast<char>(0xF0U | (cp >> 18U)));
        out.push_back(static_cast<char>(0x80U | ((cp >> 12U) & 0x3FU)));
        out.push_back(static_cast<char>(0x80U | ((cp >> 6U) & 0x3FU)));
        out.push_back(static_cast<char>(0x80U | (cp & 0x3FU)));
    }
}

/// Decodes one code point starting at `i`. On malformed input returns
/// nullopt and advances by one byte, so decoding always makes progress.
std::optional<char32_t> decode_utf8(std::string_view s, std::size_t& i) {
    const auto lead = static_cast<unsigned char>(s[i]);
    if (lead < 0x80) {
        ++i;
        return lead;
    }
    std::size_t len = 0;
    char32_t cp = 0;
    char32_t min = 0;
    if ((lead & 0xE0U) == 0xC0U) {
        len = 2;
        cp = lead & 0x1FU;
        min = 0x80;
    } else if ((lead & 0xF0U) == 0xE0U) {
        len = 3;
        cp = lead & 0x0FU;
        min = 0x800;
    } else if ((lead & 0xF8U) == 0xF0U) {
        len = 4;
        cp = lead & 0x07U;
        min = 0x10000;
    } else {
        ++i;
        return std::nullopt;
    }
    if (len > s.size() - i) {
        ++i;
        return std::nullopt;
    }
    for (std::size_t k = 1; k < len; ++k) {
        const auto cont = static_cast<unsigned char>(s[i + k]);
        if ((cont & 0xC0U) != 0x80U) {
            ++i;
            return std::nullopt;
        }
        cp = (cp << 6U) | (cont & 0x3FU);
    }
    if (cp < min || cp > 0x10FFFF || (cp >= 0xD800 && cp <= 0xDFFF)) {
        ++i;
        return std::nullopt;
    }
    i += len;
    return cp;
}

bool needs_display_escape(char32_t cp) {
    if (cp < 0x20 || cp == 0x7F || (cp >= 0x80 && cp <= 0x9F)) {
        return true;
    }
    // Bidirectional formatting characters can visually reorder text and are
    // a known way to disguise file names and strings ("Trojan Source").
    return cp == 0x200E || cp == 0x200F || (cp >= 0x202A && cp <= 0x202E) || (cp >= 0x2066 && cp <= 0x2069);
}

}  // namespace

std::string sanitize_utf8(std::string_view input) {
    std::string out;
    out.reserve(input.size());
    std::size_t i = 0;
    while (i < input.size()) {
        const auto cp = decode_utf8(input, i);
        append_utf8(out, cp.value_or(kReplacement));
    }
    return out;
}

std::string utf16le_to_utf8(Bytes data) {
    std::string out;
    out.reserve(data.size() / 2);
    const std::size_t units = data.size() / 2;
    std::size_t i = 0;
    auto unit_at = [&](std::size_t idx) {
        return static_cast<char32_t>(data[2 * idx] | (static_cast<unsigned>(data[2 * idx + 1]) << 8U));
    };
    while (i < units) {
        const char32_t u = unit_at(i++);
        if (u >= 0xD800 && u <= 0xDBFF) {
            if (i < units) {
                const char32_t low = unit_at(i);
                if (low >= 0xDC00 && low <= 0xDFFF) {
                    ++i;
                    append_utf8(out, 0x10000 + ((u - 0xD800) << 10U) + (low - 0xDC00));
                    continue;
                }
            }
            append_utf8(out, kReplacement);
        } else if (u >= 0xDC00 && u <= 0xDFFF) {
            append_utf8(out, kReplacement);
        } else {
            append_utf8(out, u);
        }
    }
    return out;
}

std::string escape_display(std::string_view input) {
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out;
    out.reserve(input.size());
    std::size_t i = 0;
    while (i < input.size()) {
        const auto cp = decode_utf8(input, i).value_or(kReplacement);
        if (!needs_display_escape(cp)) {
            append_utf8(out, cp);
            continue;
        }
        if (cp < 0x100) {
            out += "\\x";
            out.push_back(kHex[(cp >> 4U) & 0xFU]);
            out.push_back(kHex[cp & 0xFU]);
        } else {
            out += "\\u{";
            for (int shift = 12; shift >= 0; shift -= 4) {
                out.push_back(kHex[(cp >> static_cast<unsigned>(shift)) & 0xFU]);
            }
            out += "}";
        }
    }
    return out;
}

std::string hex(std::uint64_t value, int min_digits) {
    static constexpr char kHex[] = "0123456789ABCDEF";
    std::array<char, 16> buf{};
    int n = 0;
    do {
        buf[static_cast<std::size_t>(n++)] = kHex[value & 0xFU];
        value >>= 4U;
    } while (value != 0);
    while (n < min_digits && n < 16) {
        buf[static_cast<std::size_t>(n++)] = '0';
    }
    std::string out = "0x";
    while (n > 0) {
        out.push_back(buf[static_cast<std::size_t>(--n)]);
    }
    return out;
}

std::string format_utc(std::int64_t unix_seconds) {
    // Civil-from-days algorithm (H. Hinnant), valid for the full int64 day range
    // we can produce from a 32-bit PE timestamp.
    std::int64_t days = unix_seconds / 86400;
    std::int64_t secs = unix_seconds % 86400;
    if (secs < 0) {
        secs += 86400;
        --days;
    }
    days += 719468;
    const std::int64_t era = (days >= 0 ? days : days - 146096) / 146097;
    const std::int64_t doe = days - era * 146097;
    const std::int64_t yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    std::int64_t year = yoe + era * 400;
    const std::int64_t doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    const std::int64_t mp = (5 * doy + 2) / 153;
    const std::int64_t day = doy - (153 * mp + 2) / 5 + 1;
    const std::int64_t month = mp < 10 ? mp + 3 : mp - 9;
    if (month <= 2) {
        ++year;
    }
    std::array<char, 64> buf{};
    std::snprintf(buf.data(), buf.size(), "%04lld-%02lld-%02lld %02lld:%02lld:%02lld UTC", static_cast<long long>(year),
                  static_cast<long long>(month), static_cast<long long>(day), static_cast<long long>(secs / 3600),
                  static_cast<long long>((secs % 3600) / 60), static_cast<long long>(secs % 60));
    return buf.data();
}

std::string format_fixed(double value, int decimals) {
    if (!std::isfinite(value)) {
        return "nan";
    }
    if (decimals < 0) {
        decimals = 0;
    }
    if (decimals > 9) {
        decimals = 9;
    }
    long long scale = 1;
    for (int i = 0; i < decimals; ++i) {
        scale *= 10;
    }
    if (std::fabs(value) * static_cast<double>(scale) > 9.0e17) {
        return "overflow";
    }
    const long long scaled = std::llround(value * static_cast<double>(scale));
    const bool negative = scaled < 0;
    const unsigned long long mag =
        negative ? static_cast<unsigned long long>(-scaled) : static_cast<unsigned long long>(scaled);
    const auto uscale = static_cast<unsigned long long>(scale);
    std::string out = negative ? "-" : "";
    out += std::to_string(mag / uscale);
    if (decimals > 0) {
        std::string frac = std::to_string(mag % uscale);
        out += '.';
        out.append(static_cast<std::size_t>(decimals) - frac.size(), '0');
        out += frac;
    }
    return out;
}

}  // namespace peparser
