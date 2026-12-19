// SPDX-License-Identifier: MIT
#include <exception>
#include <iostream>
#include <new>
#include <string_view>
#include <vector>

#include "cli.hpp"

int main(int argc, char** argv) {
    try {
        std::vector<std::string_view> args;
        for (int i = 1; i < argc; ++i) {
            args.emplace_back(argv[i]);
        }
        return peparser::cli::run(args, std::cout, std::cerr);
    } catch (const std::bad_alloc&) {
        std::cerr << "peparser: out of memory\n";
    } catch (const std::exception& e) {
        std::cerr << "peparser: unexpected error: " << e.what() << '\n';
    }
    return peparser::cli::kExitIoError;
}
