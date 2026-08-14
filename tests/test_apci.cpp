#include <catch2/catch_test_macros.hpp>

#include "iec104/apci.hpp"

using namespace iec104::apci;

// --- Hand-computed I-format APDU: N(S)=5, N(R)=3, ASDU payload {0xDE, 0xAD}.
//
// Control field encoding (bit0 of octet1 = format bit, 0 = I-format):
//   N(S)=5:  low7 = 5 = 0b0000101; octet1 = (low7<<1)|0 = 0b00001010 = 0x0A
//            high8 = 0;            octet2 = 0x00
//   N(R)=3:  low7 = 3 = 0b0000011; octet3 = (low7<<1)|0 = 0b00000110 = 0x06
//            high8 = 0;            octet4 = 0x00
// Length L = 4 control bytes + 2 ASDU bytes = 6. Total APDU = 2 + L = 8 bytes.
static const std::vector<uint8_t> kIFrame = {
    0x68, 0x06, 0x0A, 0x00, 0x06, 0x00, 0xDE, 0xAD,
};

TEST_CASE("parses a well-formed I-format APDU", "[apci]") {
    auto result = parse(kIFrame);
    REQUIRE(result.apdu.has_value());
    REQUIRE_FALSE(result.error.has_value());

    const auto& a = *result.apdu;
    CHECK(a.format == FrameFormat::I);
    CHECK(a.send_seq == 5);
    CHECK(a.recv_seq == 3);
    CHECK(a.asdu == std::vector<uint8_t>{0xDE, 0xAD});
    CHECK(result.consumed == 8);
}

TEST_CASE("serialize is a faithful inverse of parse (I-format)", "[apci]") {
    auto result = parse(kIFrame);
    REQUIRE(result.apdu.has_value());
    auto bytes = serialize(*result.apdu);
    CHECK(bytes == kIFrame);
}

TEST_CASE("parses a well-formed S-format APDU", "[apci]") {
    // N(R)=7: low7=7=0b0000111; octet3=(7<<1)|0=0x0E; octet4=0x00.
    // octet1 = 0b00000001 (format bits 01, rest unused); octet2 = 0x00.
    // L = 4 (no ASDU). Total = 6 bytes.
    std::vector<uint8_t> s_frame = {0x68, 0x04, 0x01, 0x00, 0x0E, 0x00};
    auto result = parse(s_frame);
    REQUIRE(result.apdu.has_value());
    CHECK(result.apdu->format == FrameFormat::S);
    CHECK(result.apdu->recv_seq == 7);
    CHECK(result.apdu->asdu.empty());
}

TEST_CASE("serialize is a faithful inverse of parse (S-format)", "[apci]") {
    std::vector<uint8_t> s_frame = {0x68, 0x04, 0x01, 0x00, 0x0E, 0x00};
    auto result = parse(s_frame);
    REQUIRE(result.apdu.has_value());
    CHECK(serialize(*result.apdu) == s_frame);
}

TEST_CASE("parses STARTDT activation (U-format)", "[apci]") {
    // U-format: octet1 bits0-1=11; STARTDT subfield (bits2-3) = 01 (ACT).
    // octet1 = 0b00000111 = 0x07.
    std::vector<uint8_t> u_frame = {0x68, 0x04, 0x07, 0x00, 0x00, 0x00};
    auto result = parse(u_frame);
    REQUIRE(result.apdu.has_value());
    CHECK(result.apdu->format == FrameFormat::U);
    CHECK(result.apdu->u_function == UFunction::StartDtAct);
}

TEST_CASE("parses STARTDT confirmation (U-format)", "[apci]") {
    // STARTDT subfield (bits2-3) = 10 (CON). octet1 = 0b00001011 = 0x0B.
    std::vector<uint8_t> u_frame = {0x68, 0x04, 0x0B, 0x00, 0x00, 0x00};
    auto result = parse(u_frame);
    REQUIRE(result.apdu.has_value());
    CHECK(result.apdu->format == FrameFormat::U);
    CHECK(result.apdu->u_function == UFunction::StartDtCon);
}

TEST_CASE("parses TESTFR activation and confirmation (U-format)", "[apci]") {
    // TESTFR subfield is bits6-7. ACT=01 -> octet1 = 0x03 | (0x01<<6) = 0x43.
    std::vector<uint8_t> act = {0x68, 0x04, 0x43, 0x00, 0x00, 0x00};
    auto r1 = parse(act);
    REQUIRE(r1.apdu.has_value());
    CHECK(r1.apdu->u_function == UFunction::TestFrAct);

    // CON=10 -> octet1 = 0x03 | (0x02<<6) = 0x83.
    std::vector<uint8_t> con = {0x68, 0x04, 0x83, 0x00, 0x00, 0x00};
    auto r2 = parse(con);
    REQUIRE(r2.apdu.has_value());
    CHECK(r2.apdu->u_function == UFunction::TestFrCon);
}

TEST_CASE("serialize round-trips every U-format function", "[apci]") {
    for (auto fn : {UFunction::StartDtAct, UFunction::StartDtCon, UFunction::StopDtAct,
                    UFunction::StopDtCon, UFunction::TestFrAct, UFunction::TestFrCon}) {
        Apdu a;
        a.format = FrameFormat::U;
        a.u_function = fn;
        auto bytes = serialize(a);
        auto result = parse(bytes);
        REQUIRE(result.apdu.has_value());
        CHECK(result.apdu->u_function == fn);
    }
}

TEST_CASE("rejects a buffer shorter than the minimal APCI header", "[apci][errors]") {
    std::vector<uint8_t> tiny = {0x68, 0x04, 0x07, 0x00, 0x00}; // 5 bytes, need 6
    auto result = parse(tiny);
    CHECK_FALSE(result.apdu.has_value());
    REQUIRE(result.error.has_value());
    CHECK(*result.error == ParseError::TooShort);
}

TEST_CASE("rejects a frame with the wrong start byte", "[apci][errors]") {
    std::vector<uint8_t> bad_start = {0x00, 0x04, 0x07, 0x00, 0x00, 0x00};
    auto result = parse(bad_start);
    CHECK_FALSE(result.apdu.has_value());
    REQUIRE(result.error.has_value());
    CHECK(*result.error == ParseError::BadStartByte);
}

TEST_CASE("rejects a length field below the minimum control-field size", "[apci][errors]") {
    // L=2 is below the mandatory 4 control bytes.
    std::vector<uint8_t> bad_len = {0x68, 0x02, 0x01, 0x00, 0x0E, 0x00};
    auto result = parse(bad_len);
    CHECK_FALSE(result.apdu.has_value());
    REQUIRE(result.error.has_value());
    CHECK(*result.error == ParseError::LengthMismatch);
}

TEST_CASE("rejects a length field the buffer can't satisfy", "[apci][errors]") {
    // L=0x0A (10) claims a 12-byte APDU, but only 8 bytes are supplied.
    std::vector<uint8_t> truncated = {0x68, 0x0A, 0x0A, 0x00, 0x06, 0x00, 0xDE, 0xAD};
    auto result = parse(truncated);
    CHECK_FALSE(result.apdu.has_value());
    REQUIRE(result.error.has_value());
    CHECK(*result.error == ParseError::LengthMismatch);
}

TEST_CASE("rejects a supervisory frame carrying unexpected payload bytes", "[apci][errors]") {
    // S-format (octet1 bits0-1=01) but L=6, implying 2 bytes of "ASDU" that
    // an S-frame must never carry.
    std::vector<uint8_t> bad_s = {0x68, 0x06, 0x01, 0x00, 0x0E, 0x00, 0xAA, 0xBB};
    auto result = parse(bad_s);
    CHECK_FALSE(result.apdu.has_value());
    REQUIRE(result.error.has_value());
    CHECK(*result.error == ParseError::UnexpectedAsduInSupervisory);
}

TEST_CASE("a valid frame with trailing bytes (next APDU on the stream) parses only its own APDU",
          "[apci]") {
    std::vector<uint8_t> two_frames = kIFrame;
    two_frames.insert(two_frames.end(), {0x68, 0x04, 0x07, 0x00, 0x00, 0x00}); // start of next APDU
    auto result = parse(two_frames);
    REQUIRE(result.apdu.has_value());
    CHECK(result.apdu->send_seq == 5);
    CHECK(result.consumed == 8);
}
