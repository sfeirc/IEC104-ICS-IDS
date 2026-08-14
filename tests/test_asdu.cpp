#include <catch2/catch_test_macros.hpp>

#include "iec104/asdu.hpp"

using namespace iec104::asdu;

// --- Hand-computed M_SP_NA_1 (type 1), SQ=0, 1 object: common address 1,
// IOA 1001, value 1 (SPI=on), cause of transmission 3 (spontaneous).
//   type_id = 0x01
//   vsq      = 0x01           (SQ=0, count=1)
//   cot1     = 0x03           (cause=3, test=0, P/N=0)
//   orig     = 0x00
//   ca       = 0x01, 0x00     (little-endian: 1)
//   ioa      = 0xE9, 0x03, 0x00  (little-endian 24-bit: 1001 = 0x03E9)
//   value    = 0x01
static const std::vector<uint8_t> kSinglePoint = {
    0x01, 0x01, 0x03, 0x00, 0x01, 0x00, 0xE9, 0x03, 0x00, 0x01,
};

TEST_CASE("parses a M_SP_NA_1 single information object (SQ=0)", "[asdu]") {
    auto result = parse(kSinglePoint);
    REQUIRE(result.asdu.has_value());
    REQUIRE_FALSE(result.error.has_value());

    const auto& a = *result.asdu;
    CHECK(a.type_id == M_SP_NA_1);
    CHECK_FALSE(a.sq);
    CHECK(a.cause == 3);
    CHECK_FALSE(a.test_flag);
    CHECK_FALSE(a.negative_flag);
    CHECK(a.originator_address == 0);
    CHECK(a.common_address == 1);
    REQUIRE(a.objects.size() == 1);
    CHECK(a.objects[0].address == 1001);
    CHECK(a.objects[0].value == 1);
}

TEST_CASE("serialize is a faithful inverse of parse (M_SP_NA_1)", "[asdu]") {
    auto result = parse(kSinglePoint);
    REQUIRE(result.asdu.has_value());
    CHECK(serialize(*result.asdu) == kSinglePoint);
}

// --- Hand-computed C_SC_NA_1 (type 45), single command: common address 1,
// IOA 100, value 1 (SCS=on, S/E=execute), cause 6 (activation).
static const std::vector<uint8_t> kSingleCommand = {
    0x2D, 0x01, 0x06, 0x00, 0x01, 0x00, 0x64, 0x00, 0x00, 0x01,
};

TEST_CASE("parses a C_SC_NA_1 single command", "[asdu]") {
    auto result = parse(kSingleCommand);
    REQUIRE(result.asdu.has_value());
    const auto& a = *result.asdu;
    CHECK(a.type_id == C_SC_NA_1);
    CHECK(a.cause == 6);
    CHECK(a.common_address == 1);
    REQUIRE(a.objects.size() == 1);
    CHECK(a.objects[0].address == 100);
    CHECK(a.objects[0].value == 1);
    CHECK(is_command(a.type_id));
}

// --- Hand-computed C_DC_NA_1 (type 46), double command: common address 1,
// IOA 101, value 2 (DCS=ON), cause 6.
static const std::vector<uint8_t> kDoubleCommand = {
    0x2E, 0x01, 0x06, 0x00, 0x01, 0x00, 0x65, 0x00, 0x00, 0x02,
};

TEST_CASE("parses a C_DC_NA_1 double command", "[asdu]") {
    auto result = parse(kDoubleCommand);
    REQUIRE(result.asdu.has_value());
    const auto& a = *result.asdu;
    CHECK(a.type_id == C_DC_NA_1);
    CHECK(a.common_address == 1);
    REQUIRE(a.objects.size() == 1);
    CHECK(a.objects[0].address == 101);
    CHECK(a.objects[0].value == 2);
    CHECK(is_command(a.type_id));
}

// --- Hand-computed SQ=1 sequence of 3 consecutive M_SP_NA_1 objects:
// common address 2, base IOA 2000 (0x07D0), values [1, 0, 1], cause 1.
static const std::vector<uint8_t> kSequence = {
    0x01, 0x83, 0x01, 0x00, 0x02, 0x00, 0xD0, 0x07, 0x00, 0x01, 0x00, 0x01,
};

TEST_CASE("parses SQ=1 sequence of consecutive M_SP_NA_1 objects", "[asdu]") {
    auto result = parse(kSequence);
    REQUIRE(result.asdu.has_value());
    const auto& a = *result.asdu;
    CHECK(a.sq);
    CHECK(a.common_address == 2);
    REQUIRE(a.objects.size() == 3);
    CHECK(a.objects[0].address == 2000);
    CHECK(a.objects[0].value == 1);
    CHECK(a.objects[1].address == 2001);
    CHECK(a.objects[1].value == 0);
    CHECK(a.objects[2].address == 2002);
    CHECK(a.objects[2].value == 1);
}

TEST_CASE("serialize is a faithful inverse of parse (SQ=1 sequence)", "[asdu]") {
    auto result = parse(kSequence);
    REQUIRE(result.asdu.has_value());
    CHECK(serialize(*result.asdu) == kSequence);
}

TEST_CASE("rejects an ASDU shorter than the minimal header", "[asdu][errors]") {
    std::vector<uint8_t> tiny = {0x01, 0x01, 0x03, 0x00, 0x01}; // 5 bytes, need 6
    auto result = parse(tiny);
    CHECK_FALSE(result.asdu.has_value());
    REQUIRE(result.error.has_value());
    CHECK(*result.error == ParseError::TooShort);
}

TEST_CASE("rejects a variable structure qualifier declaring zero objects", "[asdu][errors]") {
    std::vector<uint8_t> zero_objects = {0x01, 0x00, 0x03, 0x00, 0x01, 0x00}; // count=0
    auto result = parse(zero_objects);
    CHECK_FALSE(result.asdu.has_value());
    REQUIRE(result.error.has_value());
    CHECK(*result.error == ParseError::InvalidObjectCount);
}

TEST_CASE("rejects a declared object count the buffer can't satisfy", "[asdu][errors]") {
    // vsq=0x02 (SQ=0, count=2) needs 2*4=8 object bytes, only 4 are supplied.
    std::vector<uint8_t> truncated = {0x01, 0x02, 0x03, 0x00, 0x01, 0x00, 0xE9, 0x03, 0x00, 0x01};
    auto result = parse(truncated);
    CHECK_FALSE(result.asdu.has_value());
    REQUIRE(result.error.has_value());
    CHECK(*result.error == ParseError::TruncatedObjects);
}
