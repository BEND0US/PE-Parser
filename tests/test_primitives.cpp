// SPDX-License-Identifier: MIT
// Tests for low-level building blocks: bounds checks, hashing, entropy,
// text sanitization, string extraction and the JSON writer.
#include <cstdint>
#include <limits>
#include <string>
#include <vector>

#include "peparser/binary.hpp"
#include "peparser/entropy.hpp"
#include "peparser/hash.hpp"
#include "peparser/json_writer.hpp"
#include "peparser/strings.hpp"
#include "peparser/text.hpp"
#include "test_framework.hpp"

using namespace peparser;

namespace {
Bytes as_bytes(const std::string& s) {
    return {reinterpret_cast<const std::uint8_t*>(s.data()), s.size()};
}
}  // namespace

// --- binary.hpp -----------------------------------------------------------------

TEST_CASE(range_in_bounds_handles_edges_and_overflow) {
    CHECK(range_in_bounds(10, 0, 10));
    CHECK(range_in_bounds(10, 10, 0));
    CHECK(!range_in_bounds(10, 10, 1));
    CHECK(!range_in_bounds(10, 11, 0));
    CHECK(!range_in_bounds(10, 5, 6));
    constexpr auto max = std::numeric_limits<std::uint64_t>::max();
    CHECK(!range_in_bounds(10, max, 2));  // offset + length would wrap
    CHECK(!range_in_bounds(10, 2, max));
}

TEST_CASE(read_le_decodes_little_endian_and_rejects_out_of_bounds) {
    const std::vector<std::uint8_t> buf = {0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08};
    CHECK_EQ(read_le<std::uint8_t>(buf, 7).value(), 0x08);
    CHECK_EQ(read_le<std::uint16_t>(buf, 0).value(), 0x0201);
    CHECK_EQ(read_le<std::uint32_t>(buf, 1).value(), 0x05040302U);
    CHECK_EQ(read_le<std::uint64_t>(buf, 0).value(), 0x0807060504030201ULL);
    CHECK(!read_le<std::uint32_t>(buf, 5));
    CHECK(!read_le<std::uint64_t>(buf, 1));
    CHECK(!read_le<std::uint16_t>(Bytes{}, 0));
    CHECK(!read_le<std::uint16_t>(buf, std::numeric_limits<std::uint64_t>::max()));
}

TEST_CASE(checked_arithmetic_detects_overflow) {
    CHECK_EQ(checked_add<std::uint32_t>(1, 2).value(), 3U);
    CHECK(!checked_add<std::uint32_t>(0xFFFFFFFF, 1));
    CHECK_EQ(checked_mul<std::uint32_t>(0x10000, 0xFFFF).value(), 0xFFFF0000U);
    CHECK(!checked_mul<std::uint32_t>(0x10000, 0x10000));
    CHECK_EQ(checked_mul<std::uint64_t>(0, 12345).value(), 0ULL);
    CHECK(is_power_of_two(512));
    CHECK(!is_power_of_two(0));
    CHECK(!is_power_of_two(600));
}

TEST_CASE(field_reader_flags_short_reads) {
    const std::vector<std::uint8_t> buf = {0xAA, 0xBB, 0xCC};
    FieldReader r(buf, 0);
    CHECK_EQ(r.get<std::uint16_t>(), 0xBBAA);
    CHECK(r.ok());
    CHECK_EQ(r.get<std::uint16_t>(), 0);  // Only one byte left.
    CHECK(!r.ok());

    FieldReader far(buf, std::numeric_limits<std::uint64_t>::max() - 1);
    far.skip(10);  // Must not wrap around.
    CHECK(!far.ok());
    CHECK_EQ(far.get<std::uint8_t>(), 0);
}

TEST_CASE(subspan_checked_rejects_out_of_range) {
    const std::vector<std::uint8_t> buf(16, 0);
    CHECK(subspan_checked(buf, 0, 16).has_value());
    CHECK(!subspan_checked(buf, 8, 9).has_value());
}

// --- hash.hpp (RFC 1321, FIPS 180 test vectors) ------------------------------------

TEST_CASE(md5_matches_rfc1321_vectors) {
    CHECK_EQ(md5_hex(as_bytes("")), std::string("d41d8cd98f00b204e9800998ecf8427e"));
    CHECK_EQ(md5_hex(as_bytes("abc")), std::string("900150983cd24fb0d6963f7d28e17f72"));
    CHECK_EQ(md5_hex(as_bytes("message digest")), std::string("f96b697d7cb7938d525a2f31aaf161d0"));
    CHECK_EQ(md5_hex(as_bytes("12345678901234567890123456789012345678901234567890123456789012345678901234567890")),
             std::string("57edf4a22be3c955ac49da2e2107b67a"));
}

TEST_CASE(sha1_matches_fips_vectors) {
    CHECK_EQ(sha1_hex(as_bytes("")), std::string("da39a3ee5e6b4b0d3255bfef95601890afd80709"));
    CHECK_EQ(sha1_hex(as_bytes("abc")), std::string("a9993e364706816aba3e25717850c26c9cd0d89d"));
    CHECK_EQ(sha1_hex(as_bytes("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq")),
             std::string("84983e441c3bd26ebaae4aa1f95129e5e54670f1"));
}

TEST_CASE(sha256_matches_fips_vectors) {
    CHECK_EQ(sha256_hex(as_bytes("")), std::string("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"));
    CHECK_EQ(sha256_hex(as_bytes("abc")),
             std::string("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"));
    CHECK_EQ(sha256_hex(as_bytes("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq")),
             std::string("248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"));
}

TEST_CASE(hashes_of_one_million_a) {
    const std::string million(1000000, 'a');
    CHECK_EQ(md5_hex(as_bytes(million)), std::string("7707d6ae4e027c70eea2a935c2296f21"));
    CHECK_EQ(sha1_hex(as_bytes(million)), std::string("34aa973cd4c4daa4f61eeb2bdbad27316534016f"));
    CHECK_EQ(sha256_hex(as_bytes(million)),
             std::string("cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"));
}

TEST_CASE(hashes_handle_padding_boundaries) {
    // Lengths around the 55/56/64-byte padding boundaries must not crash and
    // must differ from each other.
    std::string previous;
    for (const std::size_t len : std::initializer_list<std::size_t>{55, 56, 57, 63, 64, 65, 119, 120, 128}) {
        const auto h = sha256_hex(as_bytes(std::string(len, 'x')));
        CHECK_EQ(h.size(), std::size_t{64});
        CHECK(h != previous);
        previous = h;
    }
}

// --- entropy.hpp ------------------------------------------------------------------

TEST_CASE(entropy_of_known_distributions) {
    CHECK_EQ(shannon_entropy(Bytes{}), 0.0);
    const std::vector<std::uint8_t> zeros(4096, 0);
    CHECK_EQ(shannon_entropy(zeros), 0.0);
    std::vector<std::uint8_t> uniform;
    for (int r = 0; r < 16; ++r) {
        for (int b = 0; b < 256; ++b) uniform.push_back(static_cast<std::uint8_t>(b));
    }
    CHECK(shannon_entropy(uniform) > 7.9999);
    const std::vector<std::uint8_t> two = {0, 1, 0, 1, 0, 1, 0, 1};
    CHECK(shannon_entropy(two) > 0.9999 && shannon_entropy(two) < 1.0001);

    EntropyAccumulator acc;
    acc.add(std::vector<std::uint8_t>{0, 0});
    acc.add(std::vector<std::uint8_t>{1, 1});
    CHECK(acc.value() > 0.9999 && acc.value() < 1.0001);
    CHECK_EQ(acc.total(), 4ULL);
}

// --- text.hpp ---------------------------------------------------------------------

TEST_CASE(sanitize_utf8_replaces_invalid_sequences) {
    CHECK_EQ(sanitize_utf8("plain"), std::string("plain"));
    CHECK_EQ(sanitize_utf8("caf\xC3\xA9"), std::string("caf\xC3\xA9"));
    CHECK_EQ(sanitize_utf8("\xFF"), std::string("\xEF\xBF\xBD"));
    CHECK_EQ(sanitize_utf8("\xC0\xAF"), std::string("\xEF\xBF\xBD\xEF\xBF\xBD"));                  // Overlong '/'.
    CHECK_EQ(sanitize_utf8("\xED\xA0\x80"), std::string("\xEF\xBF\xBD\xEF\xBF\xBD\xEF\xBF\xBD"));  // Surrogate.
    CHECK_EQ(sanitize_utf8("\xE2\x82"), std::string("\xEF\xBF\xBD\xEF\xBF\xBD"));                  // Truncated.
}

TEST_CASE(utf16le_conversion_handles_surrogates) {
    const std::vector<std::uint8_t> hi = {'H', 0, 'i', 0};
    CHECK_EQ(utf16le_to_utf8(hi), std::string("Hi"));
    const std::vector<std::uint8_t> emoji = {0x3D, 0xD8, 0x00, 0xDE};  // U+1F600
    CHECK_EQ(utf16le_to_utf8(emoji), std::string("\xF0\x9F\x98\x80"));
    const std::vector<std::uint8_t> lone = {0x3D, 0xD8, 'A', 0};
    CHECK_EQ(utf16le_to_utf8(lone), std::string("\xEF\xBF\xBD"
                                                "A"));
    const std::vector<std::uint8_t> odd = {'A', 0, 'B'};
    CHECK_EQ(utf16le_to_utf8(odd), std::string("A"));
}

TEST_CASE(escape_display_neutralises_terminal_and_bidi_controls) {
    CHECK_EQ(escape_display("ok.text"), std::string("ok.text"));
    CHECK_EQ(escape_display("\x1b[31mred"), std::string("\\x1b[31mred"));
    CHECK_EQ(escape_display("a\nb\tc"), std::string("a\\x0ab\\x09c"));
    CHECK_EQ(escape_display("exe\xE2\x80\xAEtxt.scr"), std::string("exe\\u{202e}txt.scr"));
    CHECK_EQ(escape_display("\xC2\x9B"), std::string("\\x9b"));  // C1 CSI
    CHECK_EQ(escape_display("\xFF"), std::string("\xEF\xBF\xBD"));
}

TEST_CASE(hex_and_number_formatting) {
    CHECK_EQ(hex(0), std::string("0x0"));
    CHECK_EQ(hex(0x1A2B, 8), std::string("0x00001A2B"));
    CHECK_EQ(hex(0xFFFFFFFFFFFFFFFFULL), std::string("0xFFFFFFFFFFFFFFFF"));
    CHECK_EQ(format_fixed(7.25, 2), std::string("7.25"));
    CHECK_EQ(format_fixed(0.0005, 3), std::string("0.001"));
    CHECK_EQ(format_fixed(3.0, 0), std::string("3"));
    CHECK_EQ(format_fixed(-1.5, 1), std::string("-1.5"));
}

TEST_CASE(format_utc_produces_calendar_dates) {
    CHECK_EQ(format_utc(0), std::string("1970-01-01 00:00:00 UTC"));
    CHECK_EQ(format_utc(951782400), std::string("2000-02-29 00:00:00 UTC"));
    CHECK_EQ(format_utc(0xFFFFFFFF), std::string("2106-02-07 06:28:15 UTC"));
    CHECK_EQ(format_utc(-1), std::string("1969-12-31 23:59:59 UTC"));
}

// --- strings.hpp ------------------------------------------------------------------

TEST_CASE(extract_strings_finds_ascii_and_utf16) {
    std::vector<std::uint8_t> buf = {0x00, 0x01};
    const std::string ascii = "kernel32.dll";
    buf.insert(buf.end(), ascii.begin(), ascii.end());
    buf.push_back(0);
    buf.push_back(0xFF);
    for (const char c : std::string("Unicode!")) {
        buf.push_back(static_cast<std::uint8_t>(c));
        buf.push_back(0);
    }
    buf.insert(buf.end(), {'a', 'b', 0});  // Too short.

    const auto result = extract_strings(buf);
    REQUIRE(result.strings.size() == 2);
    CHECK_EQ(result.strings[0].text, ascii);
    CHECK_EQ(result.strings[0].offset, 2ULL);
    CHECK(result.strings[0].encoding == StringEncoding::Ascii);
    CHECK_EQ(result.strings[1].text, std::string("Unicode!"));
    CHECK(result.strings[1].encoding == StringEncoding::Utf16le);
    CHECK(!result.limit_reached);
}

TEST_CASE(extract_strings_respects_limits) {
    std::string text;
    for (int i = 0; i < 50; ++i) text += "string" + std::to_string(i) + '\0';
    StringOptions opt;
    opt.max_count = 10;
    const auto limited = extract_strings(as_bytes(text), opt);
    CHECK_EQ(limited.strings.size(), std::size_t{10});
    CHECK(limited.limit_reached);

    const std::string long_run(5000, 'A');
    StringOptions trunc;
    trunc.max_length = 100;
    const auto truncated = extract_strings(as_bytes(long_run), trunc);
    REQUIRE(truncated.strings.size() == 1);
    CHECK_EQ(truncated.strings[0].text.size(), std::size_t{100});
    CHECK(truncated.strings[0].truncated);
}

// --- json_writer.hpp --------------------------------------------------------------

TEST_CASE(json_quote_escapes_everything_required) {
    CHECK_EQ(JsonWriter::quote("a\"b\\c"), std::string("\"a\\\"b\\\\c\""));
    CHECK_EQ(JsonWriter::quote("\n\t\x01\x7f"), std::string("\"\\n\\t\\u0001\\u007f\""));
    CHECK_EQ(JsonWriter::quote("\xFF"), std::string("\"\xEF\xBF\xBD\""));
}

TEST_CASE(json_writer_produces_compact_structure) {
    JsonWriter w(0);
    w.begin_object();
    w.field("a", std::uint64_t{1});
    w.key("b").begin_array().value(true).null().value("x").end_array();
    w.key("c").begin_object().end_object();
    w.key("d").value(0.5, 2);
    w.end_object();
    CHECK_EQ(w.str(), std::string("{\"a\":1,\"b\":[true,null,\"x\"],\"c\":{},\"d\":0.50}"));
}
