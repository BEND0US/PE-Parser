// SPDX-License-Identifier: MIT
//
// Bounds-checked primitives for reading untrusted binary data.
//
// Every read performed by the parser goes through these helpers. They never
// index outside the supplied span, never rely on alignment or type punning,
// and report failure through std::optional instead of undefined behaviour.
#pragma once

#include <cstddef>
#include <cstdint>
#include <limits>
#include <optional>
#include <span>
#include <type_traits>

namespace peparser {

using Bytes = std::span<const std::uint8_t>;

/// True when [offset, offset + length) lies entirely inside a buffer of
/// `buffer_size` bytes. Written so that no intermediate value can overflow.
[[nodiscard]] constexpr bool range_in_bounds(std::uint64_t buffer_size, std::uint64_t offset,
                                             std::uint64_t length) noexcept {
    return offset <= buffer_size && length <= buffer_size - offset;
}

/// Reads an unsigned little-endian integer at `offset`.
template <typename T>
[[nodiscard]] constexpr std::optional<T> read_le(Bytes data, std::uint64_t offset) noexcept {
    static_assert(std::is_integral_v<T> && std::is_unsigned_v<T>, "read_le requires an unsigned type");
    if (!range_in_bounds(data.size(), offset, sizeof(T))) {
        return std::nullopt;
    }
    const auto base = static_cast<std::size_t>(offset);
    std::uint64_t value = 0;
    for (std::size_t i = 0; i < sizeof(T); ++i) {
        value |= static_cast<std::uint64_t>(data[base + i]) << (8U * i);
    }
    return static_cast<T>(value);
}

/// Returns a + b, or nullopt if the addition would overflow T.
template <typename T>
[[nodiscard]] constexpr std::optional<T> checked_add(T a, T b) noexcept {
    static_assert(std::is_integral_v<T> && std::is_unsigned_v<T>);
    if (b > std::numeric_limits<T>::max() - a) {
        return std::nullopt;
    }
    return static_cast<T>(a + b);
}

/// Returns a * b, or nullopt if the multiplication would overflow T.
template <typename T>
[[nodiscard]] constexpr std::optional<T> checked_mul(T a, T b) noexcept {
    static_assert(std::is_integral_v<T> && std::is_unsigned_v<T>);
    if (a != 0 && b > std::numeric_limits<T>::max() / a) {
        return std::nullopt;
    }
    return static_cast<T>(a * b);
}

[[nodiscard]] constexpr bool is_power_of_two(std::uint64_t value) noexcept {
    return value != 0 && (value & (value - 1)) == 0;
}

/// Sub-span [offset, offset + length), or nullopt when out of bounds.
[[nodiscard]] constexpr std::optional<Bytes> subspan_checked(Bytes data, std::uint64_t offset,
                                                             std::uint64_t length) noexcept {
    if (!range_in_bounds(data.size(), offset, length)) {
        return std::nullopt;
    }
    return data.subspan(static_cast<std::size_t>(offset), static_cast<std::size_t>(length));
}

/// Sequential little-endian field reader for fixed-layout structures.
///
/// Reading past the end does not fail loudly: it yields zero and clears
/// ok(). Callers check the full structure size up front where possible and
/// consult ok() afterwards.
class FieldReader {
public:
    FieldReader(Bytes data, std::uint64_t offset) noexcept : data_(data), pos_(offset) {}

    template <typename T>
    T get() noexcept {
        const auto value = read_le<T>(data_, pos_);
        advance(sizeof(T));
        if (!value) {
            ok_ = false;
            return T{0};
        }
        return *value;
    }

    void skip(std::uint64_t count) noexcept { advance(count); }

    [[nodiscard]] bool ok() const noexcept { return ok_; }
    [[nodiscard]] std::uint64_t position() const noexcept { return pos_; }

private:
    void advance(std::uint64_t count) noexcept {
        if (const auto next = checked_add(pos_, count)) {
            pos_ = *next;
        } else {
            pos_ = std::numeric_limits<std::uint64_t>::max();
            ok_ = false;
        }
    }

    Bytes data_;
    std::uint64_t pos_;
    bool ok_ = true;
};

}  // namespace peparser
