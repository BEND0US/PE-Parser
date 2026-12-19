// SPDX-License-Identifier: MIT
//
// Minimal streaming JSON writer (RFC 8259). Strings are sanitized to valid
// UTF-8 and all control characters are escaped, so arbitrary bytes taken from
// an analysed file always produce a parseable document.
#pragma once

#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace peparser {

class JsonWriter {
public:
    explicit JsonWriter(int indent = 2) : indent_(indent) {}

    JsonWriter& begin_object();
    JsonWriter& end_object();
    JsonWriter& begin_array();
    JsonWriter& end_array();
    JsonWriter& key(std::string_view name);

    JsonWriter& value(std::string_view text);
    JsonWriter& value(const char* text) { return value(std::string_view(text)); }
    JsonWriter& value(const std::string& text) { return value(std::string_view(text)); }
    JsonWriter& value(bool flag);
    JsonWriter& value(std::uint64_t number);
    JsonWriter& value(std::uint32_t number) { return value(static_cast<std::uint64_t>(number)); }
    JsonWriter& value(std::uint16_t number) { return value(static_cast<std::uint64_t>(number)); }
    JsonWriter& value(std::uint8_t number) { return value(static_cast<std::uint64_t>(number)); }
    JsonWriter& value(double number, int decimals = 4);
    JsonWriter& null();

    template <typename T>
    JsonWriter& field(std::string_view name, const T& v) {
        key(name);
        return value(v);
    }

    [[nodiscard]] const std::string& str() const noexcept { return out_; }

    /// Escapes `text` as a JSON string literal including the quotes.
    [[nodiscard]] static std::string quote(std::string_view text);

private:
    void before_value();
    void newline();

    struct Frame {
        bool is_object;
        bool empty;
    };
    std::string out_;
    std::vector<Frame> stack_;
    int indent_;
    bool after_key_ = false;
};

}  // namespace peparser
