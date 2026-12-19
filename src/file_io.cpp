// SPDX-License-Identifier: MIT
#include "peparser/file_io.hpp"

#include <fstream>
#include <system_error>

namespace peparser {

std::string path_to_utf8(const std::filesystem::path& path) {
    const auto u8 = path.u8string();
    return std::string(reinterpret_cast<const char*>(u8.data()), u8.size());
}

std::vector<std::uint8_t> read_file(const std::filesystem::path& path, std::uint64_t max_size) {
    std::error_code ec;
    const auto status = std::filesystem::status(path, ec);
    if (ec || !std::filesystem::exists(status)) {
        throw FileError("cannot access '" + path_to_utf8(path) + "': no such file");
    }
    if (!std::filesystem::is_regular_file(status)) {
        throw FileError("'" + path_to_utf8(path) + "' is not a regular file");
    }
    const auto size = std::filesystem::file_size(path, ec);
    if (ec) {
        throw FileError("cannot determine size of '" + path_to_utf8(path) + "': " + ec.message());
    }
    if (size > max_size) {
        throw FileError("'" + path_to_utf8(path) + "' is " + std::to_string(size) +
                        " bytes, larger than the limit of " + std::to_string(max_size) +
                        " bytes (see --max-file-size)");
    }

    std::ifstream in(path, std::ios::binary | std::ios::in);
    if (!in) {
        throw FileError("cannot open '" + path_to_utf8(path) + "' for reading");
    }
    std::vector<std::uint8_t> buffer(static_cast<std::size_t>(size));
    if (size > 0) {
        in.read(reinterpret_cast<char*>(buffer.data()), static_cast<std::streamsize>(size));
        // Tolerate files that shrank between stat and read.
        buffer.resize(static_cast<std::size_t>(in.gcount()));
    }
    if (in.bad()) {
        throw FileError("error while reading '" + path_to_utf8(path) + "'");
    }
    return buffer;
}

void write_text_file(const std::filesystem::path& path, const std::string& content) {
    std::ofstream out(path, std::ios::binary | std::ios::out | std::ios::trunc);
    if (!out) {
        throw FileError("cannot open '" + path_to_utf8(path) + "' for writing");
    }
    out.write(content.data(), static_cast<std::streamsize>(content.size()));
    if (!out) {
        throw FileError("error while writing '" + path_to_utf8(path) + "'");
    }
}

}  // namespace peparser
