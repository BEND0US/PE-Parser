// SPDX-License-Identifier: MIT
#include <cstring>
#include <exception>

#include "test_framework.hpp"

// Usage: peparser_tests [substring-filter]
int main(int argc, char** argv) {
    const char* filter = argc > 1 ? argv[1] : nullptr;
    int run = 0;
    int failed_tests = 0;
    for (const auto& test : tf::registry()) {
        if (filter != nullptr && std::strstr(test.name, filter) == nullptr) {
            continue;
        }
        ++run;
        const int before = tf::failures();
        try {
            test.body();
        } catch (const tf::AbortTest&) {
            // Failure already reported.
        } catch (const std::exception& e) {
            ++tf::failures();
            std::cerr << "    unexpected exception: " << e.what() << '\n';
        }
        const bool ok = tf::failures() == before;
        failed_tests += ok ? 0 : 1;
        std::cout << (ok ? "[ PASS ] " : "[ FAIL ] ") << test.name << '\n';
    }
    std::cout << '\n' << run << " tests, " << failed_tests << " failed, " << tf::failures() << " failed checks\n";
    if (run == 0) {
        std::cerr << "no tests matched\n";
        return 1;
    }
    return failed_tests == 0 ? 0 : 1;
}
