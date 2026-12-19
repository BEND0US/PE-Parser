// SPDX-License-Identifier: MIT
//
// Strict recursive-descent JSON validator used to verify that reports are
// well-formed. Validation only; no DOM is built.
#pragma once

#include <cctype>
#include <string_view>

namespace peparser::testing {

class JsonChecker {
public:
    explicit JsonChecker(std::string_view text) : s_(text) {}

    bool valid() {
        skip_ws();
        if (!value(0))
            return false;
        skip_ws();
        return pos_ == s_.size();
    }

private:
    bool value(int depth) {
        if (depth > 128 || pos_ >= s_.size())
            return false;
        switch (s_[pos_]) {
            case '{':
                return object(depth);
            case '[':
                return array(depth);
            case '"':
                return string();
            case 't':
                return literal("true");
            case 'f':
                return literal("false");
            case 'n':
                return literal("null");
            default:
                return number();
        }
    }
    bool object(int depth) {
        ++pos_;
        skip_ws();
        if (peek('}'))
            return ++pos_, true;
        while (true) {
            skip_ws();
            if (!string())
                return false;
            skip_ws();
            if (!peek(':'))
                return false;
            ++pos_;
            skip_ws();
            if (!value(depth + 1))
                return false;
            skip_ws();
            if (peek(',')) {
                ++pos_;
                continue;
            }
            if (peek('}'))
                return ++pos_, true;
            return false;
        }
    }
    bool array(int depth) {
        ++pos_;
        skip_ws();
        if (peek(']'))
            return ++pos_, true;
        while (true) {
            skip_ws();
            if (!value(depth + 1))
                return false;
            skip_ws();
            if (peek(',')) {
                ++pos_;
                continue;
            }
            if (peek(']'))
                return ++pos_, true;
            return false;
        }
    }
    bool string() {
        if (!peek('"'))
            return false;
        ++pos_;
        while (pos_ < s_.size()) {
            const auto c = static_cast<unsigned char>(s_[pos_]);
            if (c == '"')
                return ++pos_, true;
            if (c < 0x20)
                return false;
            if (c == '\\') {
                ++pos_;
                if (pos_ >= s_.size())
                    return false;
                const char e = s_[pos_];
                if (e == 'u') {
                    for (int i = 0; i < 4; ++i) {
                        ++pos_;
                        if (pos_ >= s_.size() || !std::isxdigit(static_cast<unsigned char>(s_[pos_])))
                            return false;
                    }
                } else if (std::string_view("\"\\/bfnrt").find(e) == std::string_view::npos) {
                    return false;
                }
            }
            ++pos_;
        }
        return false;
    }
    bool number() {
        const std::size_t start = pos_;
        if (peek('-'))
            ++pos_;
        if (!digits())
            return false;
        if (peek('.')) {
            ++pos_;
            if (!digits())
                return false;
        }
        if (peek('e') || peek('E')) {
            ++pos_;
            if (peek('+') || peek('-'))
                ++pos_;
            if (!digits())
                return false;
        }
        return pos_ > start;
    }
    bool digits() {
        const std::size_t start = pos_;
        while (pos_ < s_.size() && std::isdigit(static_cast<unsigned char>(s_[pos_]))) ++pos_;
        return pos_ > start;
    }
    bool literal(std::string_view word) {
        if (s_.substr(pos_, word.size()) != word)
            return false;
        pos_ += word.size();
        return true;
    }
    bool peek(char c) const { return pos_ < s_.size() && s_[pos_] == c; }
    void skip_ws() {
        while (pos_ < s_.size() && (s_[pos_] == ' ' || s_[pos_] == '\n' || s_[pos_] == '\r' || s_[pos_] == '\t'))
            ++pos_;
    }

    std::string_view s_;
    std::size_t pos_ = 0;
};

inline bool is_valid_json(std::string_view text) {
    return JsonChecker(text).valid();
}

}  // namespace peparser::testing
