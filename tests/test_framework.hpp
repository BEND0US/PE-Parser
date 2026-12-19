// SPDX-License-Identifier: MIT
//
// A deliberately tiny unit-test framework so the project has no external
// dependencies. Supports test registration, CHECK (continue on failure) and
// REQUIRE (abort the current test on failure).
#pragma once

#include <functional>
#include <iostream>
#include <sstream>
#include <string>
#include <vector>

namespace tf {

struct TestCase {
    const char* name;
    std::function<void()> body;
};

inline std::vector<TestCase>& registry() {
    static std::vector<TestCase> tests;
    return tests;
}

struct Registrar {
    Registrar(const char* name, std::function<void()> body) { registry().push_back({name, std::move(body)}); }
};

struct AbortTest {};

inline int& failures() {
    static int count = 0;
    return count;
}

inline bool check(bool ok, const char* expr, const char* file, int line, const std::string& detail = {}) {
    if (!ok) {
        ++failures();
        std::cerr << "    " << file << ":" << line << ": CHECK failed: " << expr;
        if (!detail.empty()) {
            std::cerr << "  [" << detail << "]";
        }
        std::cerr << '\n';
    }
    return ok;
}

template <typename A, typename B>
bool check_eq(const A& a, const B& b, const char* expr, const char* file, int line) {
    if (a == b) {
        return true;
    }
    std::ostringstream detail;
    detail << "left: " << a << ", right: " << b;
    return check(false, expr, file, line, detail.str());
}

}  // namespace tf

#define TF_CONCAT_INNER(a, b) a##b
#define TF_CONCAT(a, b) TF_CONCAT_INNER(a, b)

#define TEST_CASE(name)                                                                         \
    static void TF_CONCAT(test_fn_, name)();                                                    \
    static const ::tf::Registrar TF_CONCAT(test_reg_, name)(#name, &TF_CONCAT(test_fn_, name)); \
    static void TF_CONCAT(test_fn_, name)()

#define CHECK(expr) ::tf::check(static_cast<bool>(expr), #expr, __FILE__, __LINE__)
#define CHECK_EQ(a, b) ::tf::check_eq((a), (b), #a " == " #b, __FILE__, __LINE__)
#define REQUIRE(expr)                                                         \
    do {                                                                      \
        if (!::tf::check(static_cast<bool>(expr), #expr, __FILE__, __LINE__)) \
            throw ::tf::AbortTest{};                                          \
    } while (false)
