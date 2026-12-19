// SPDX-License-Identifier: MIT
#include "peparser/entropy.hpp"

#include <cmath>

namespace peparser {

void EntropyAccumulator::add(Bytes data) noexcept {
    for (const auto byte : data) {
        ++counts_[byte];
    }
    total_ += data.size();
}

double EntropyAccumulator::value() const noexcept {
    if (total_ == 0) {
        return 0.0;
    }
    const auto total = static_cast<double>(total_);
    double entropy = 0.0;
    for (const auto count : counts_) {
        if (count == 0) {
            continue;
        }
        const double p = static_cast<double>(count) / total;
        entropy -= p * std::log2(p);
    }
    // Guard against tiny negative values produced by floating point rounding.
    return entropy < 0.0 ? 0.0 : entropy;
}

double shannon_entropy(Bytes data) noexcept {
    EntropyAccumulator acc;
    acc.add(data);
    return acc.value();
}

}  // namespace peparser
