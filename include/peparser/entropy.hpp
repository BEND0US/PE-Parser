// SPDX-License-Identifier: MIT
#pragma once

#include <array>
#include <cstdint>

#include "peparser/binary.hpp"

namespace peparser {

/// Incremental byte histogram for computing entropy over several ranges.
class EntropyAccumulator {
public:
    void add(Bytes data) noexcept;
    [[nodiscard]] double value() const noexcept;  ///< Bits per byte, [0, 8].
    [[nodiscard]] std::uint64_t total() const noexcept { return total_; }

private:
    std::array<std::uint64_t, 256> counts_{};
    std::uint64_t total_ = 0;
};

/// Shannon entropy of `data` in bits per byte, in the range [0.0, 8.0].
/// An empty span has entropy 0.
[[nodiscard]] double shannon_entropy(Bytes data) noexcept;

}  // namespace peparser
