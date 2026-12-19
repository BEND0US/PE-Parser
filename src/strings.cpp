// SPDX-License-Identifier: MIT
#include "peparser/strings.hpp"

#include <algorithm>

namespace peparser {
namespace {

bool is_printable(std::uint8_t c) noexcept {
    return (c >= 0x20 && c <= 0x7E) || c == '\t';
}

/// Scans one encoding. `stride` is 1 for ASCII and 2 for UTF-16LE.
void scan(Bytes data, StringEncoding encoding, const StringOptions& opt, StringScanResult& result, std::size_t budget) {
    const std::size_t stride = encoding == StringEncoding::Ascii ? 1 : 2;
    auto char_at = [&](std::size_t pos) -> bool {
        if (stride == 1) {
            return is_printable(data[pos]);
        }
        return pos + 1 < data.size() && is_printable(data[pos]) && data[pos + 1] == 0;
    };

    std::size_t found = 0;
    std::size_t i = 0;
    while (i < data.size()) {
        if (!char_at(i)) {
            ++i;
            continue;
        }
        const std::size_t start = i;
        std::size_t chars = 0;
        std::string text;
        while (i < data.size() && char_at(i)) {
            if (chars < opt.max_length) {
                text.push_back(static_cast<char>(data[i]));
            }
            ++chars;
            i += stride;
        }
        if (chars >= opt.min_length) {
            if (found >= budget) {
                result.limit_reached = true;
                return;
            }
            result.strings.push_back({start, encoding, std::move(text), chars > opt.max_length});
            ++found;
        }
    }
}

}  // namespace

StringScanResult extract_strings(Bytes data, const StringOptions& options) {
    StringOptions opt = options;
    opt.min_length = std::max<std::size_t>(opt.min_length, 1);
    StringScanResult result;
    scan(data, StringEncoding::Ascii, opt, result, opt.max_count);
    const std::size_t remaining = opt.max_count - std::min(opt.max_count, result.strings.size());
    scan(data, StringEncoding::Utf16le, opt, result, remaining);
    std::stable_sort(result.strings.begin(), result.strings.end(),
                     [](const ExtractedString& a, const ExtractedString& b) { return a.offset < b.offset; });
    return result;
}

const char* to_string(StringEncoding encoding) noexcept {
    return encoding == StringEncoding::Ascii ? "ascii" : "utf-16le";
}

}  // namespace peparser
