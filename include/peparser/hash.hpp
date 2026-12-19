// SPDX-License-Identifier: MIT
//
// Self-contained MD5, SHA-1 and SHA-256 implementations used for file
// identification. No external crypto library is required.
//
// MD5 and SHA-1 are cryptographically broken; they are provided only because
// they remain the de facto identifiers used by malware repositories and
// threat-intelligence feeds. Use SHA-256 for anything security relevant.
#pragma once

#include <string>

#include "peparser/binary.hpp"

namespace peparser {

[[nodiscard]] std::string md5_hex(Bytes data);
[[nodiscard]] std::string sha1_hex(Bytes data);
[[nodiscard]] std::string sha256_hex(Bytes data);

}  // namespace peparser
