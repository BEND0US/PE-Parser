// SPDX-License-Identifier: MIT
//
// Writes small, harmless synthetic PE files that are used to demonstrate the
// analyser and to produce the example reports in examples/reports/.
//
// The "code" in these files is a handful of placeholder instructions
// (function prologue / ret); the files are never intended to be run and
// contain no functionality. They are generated rather than committed so the
// repository ships no binaries.
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <random>
#include <string>
#include <vector>

#include "pe_builder.hpp"
#include "peparser/pe_types.hpp"

using namespace peparser;
using namespace peparser::testing;

namespace {

void write(const std::filesystem::path& path, const std::vector<std::uint8_t>& data) {
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    out.write(reinterpret_cast<const char*>(data.data()), static_cast<std::streamsize>(data.size()));
    if (!out) {
        throw std::runtime_error("cannot write " + path.string());
    }
    std::cout << "wrote " << path.string() << " (" << data.size() << " bytes)\n";
}

std::vector<std::uint8_t> version_blob() {
    const std::string text = "PE Parser sample resource";
    std::vector<std::uint8_t> out;
    for (const char c : text) {
        out.push_back(static_cast<std::uint8_t>(c));
        out.push_back(0);
    }
    return out;
}

}  // namespace

int main(int argc, char** argv) {
    if (argc != 2) {
        std::cerr << "usage: generate_samples <output-directory>\n";
        return 1;
    }
    const std::filesystem::path dir(argv[1]);
    try {
        std::filesystem::create_directories(dir);

        // 1. Clean 64-bit console executable.
        auto pe64 = default_builder(true);
        pe64.resources.push_back({24, "", 1, 1033, {'<', '?', 'x', 'm', 'l', ' ', 'v', 'e', 'r', 's', 'i',
                                                    'o', 'n', '=', '"', '1', '.', '0', '"', '?', '>'}});
        write(dir / "hello_pe64.exe", pe64.build());

        // 2. Clean 32-bit executable.
        auto pe32 = default_builder(false);
        pe32.subsystem = 2;
        pe32.pdb_path = "C:\\build\\hello32\\hello32.pdb";
        write(dir / "hello_pe32.exe", pe32.build());

        // 3. 64-bit DLL with exports, forwarders, resources and a placeholder
        //    certificate table (metadata only; not a real signature).
        auto dll = default_builder(true);
        dll.is_dll = true;
        dll.subsystem = 2;
        dll.imports.push_back({"USER32.dll", {"MessageBoxW"}, {}});
        dll.exports = ExportSpec{"sample_dll64.dll",
                                 1,
                                 {{"SampleInit", 0x1000, ""},
                                  {"SampleRun", 0x1004, ""},
                                  {"", 0x1008, ""},
                                  {"SampleForward", 0, "KERNEL32.GetTickCount"}}};
        dll.resources.push_back({10, "CONFIG", 0, 1033, version_blob()});
        dll.certificate = std::vector<std::uint8_t>(48, 0x30);
        write(dir / "sample_dll64.dll", dll.build());

        // 4. A file that deliberately triggers static indicators: random
        //    (high-entropy) data in a W+X section named like a packer section,
        //    entry point in the last section, minimal imports, zero timestamp,
        //    and an appended overlay. The random bytes are inert data.
        PeBuilder demo;
        demo.pe32_plus = false;
        demo.timestamp = 0;
        std::mt19937 rng(2024);
        std::vector<std::uint8_t> noise(6144);
        for (auto& b : noise) b = static_cast<std::uint8_t>(rng());
        demo.sections.push_back(
            {"UPX0", scn::kCntUninitializedData | scn::kMemExecute | scn::kMemRead | scn::kMemWrite, {}, 0x10000});
        demo.sections.push_back(
            {"UPX1", scn::kCntInitializedData | scn::kMemExecute | scn::kMemRead | scn::kMemWrite, noise, 0});
        demo.imports.push_back({"KERNEL32.dll", {"LoadLibraryA", "GetProcAddress", "VirtualProtect"}, {}});
        demo.entry_point = 0x11000;
        demo.overlay = std::vector<std::uint8_t>(512, 0x00);
        demo.dll_characteristics = 0;
        write(dir / "indicators_demo.exe", demo.build());
    } catch (const std::exception& e) {
        std::cerr << "error: " << e.what() << '\n';
        return 1;
    }
    return 0;
}
