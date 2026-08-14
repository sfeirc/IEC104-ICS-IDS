#include "iec104/apci.hpp"

namespace iec104::apci {
namespace {

// I-format control octet 1: bit0 = 0 (format bit), bits1-7 = low 7 bits of N(S).
// S-format control octet 1: bits0-1 = 01, bits2-7 unused (0).
// U-format control octet 1: bits0-1 = 11, bits2-7 = three 2-bit subfields.
uint8_t low2(uint8_t control_byte1) { return control_byte1 & 0x03; }

uint16_t decode_seq(uint8_t lo, uint8_t hi) {
    // lo: bit0 is the format bit (always 0 for a sequence-numbered field),
    // bits1-7 are the low 7 bits of the 15-bit sequence number.
    return static_cast<uint16_t>((static_cast<uint16_t>(hi) << 7) | (lo >> 1));
}

void encode_seq(std::vector<uint8_t>& out, uint16_t seq) {
    out.push_back(static_cast<uint8_t>((seq & 0x7F) << 1));       // low byte, format bit = 0
    out.push_back(static_cast<uint8_t>((seq >> 7) & 0xFF));       // high byte
}

UFunction decode_u_function(uint8_t control_byte1) {
    const uint8_t startdt = (control_byte1 >> 2) & 0x03;
    const uint8_t stopdt = (control_byte1 >> 4) & 0x03;
    const uint8_t testfr = (control_byte1 >> 6) & 0x03;
    if (startdt == 0x01) return UFunction::StartDtAct;
    if (startdt == 0x02) return UFunction::StartDtCon;
    if (stopdt == 0x01) return UFunction::StopDtAct;
    if (stopdt == 0x02) return UFunction::StopDtCon;
    if (testfr == 0x01) return UFunction::TestFrAct;
    if (testfr == 0x02) return UFunction::TestFrCon;
    return UFunction::Unknown;
}

uint8_t encode_u_function(UFunction fn) {
    switch (fn) {
        case UFunction::StartDtAct: return 0x01 << 2;
        case UFunction::StartDtCon: return 0x02 << 2;
        case UFunction::StopDtAct:  return 0x01 << 4;
        case UFunction::StopDtCon:  return 0x02 << 4;
        case UFunction::TestFrAct:  return 0x01 << 6;
        case UFunction::TestFrCon:  return 0x02 << 6;
        case UFunction::Unknown:    return 0x00;
    }
    return 0x00;
}

} // namespace

ParseResult parse(std::span<const uint8_t> bytes) {
    ParseResult result;

    if (bytes.size() < kHeaderSize) {
        result.error = ParseError::TooShort;
        return result;
    }
    if (bytes[0] != kStartByte) {
        result.error = ParseError::BadStartByte;
        return result;
    }

    const uint8_t length = bytes[1];
    if (length < 4) {
        result.error = ParseError::LengthMismatch;
        return result;
    }
    const size_t apdu_total = 2 + static_cast<size_t>(length);
    if (bytes.size() < apdu_total) {
        result.error = ParseError::LengthMismatch;
        return result;
    }

    const uint8_t c1 = bytes[2];
    const uint8_t c2 = bytes[3];
    const uint8_t c3 = bytes[4];
    const uint8_t c4 = bytes[5];

    Apdu apdu;
    const uint8_t fmt_bits = low2(c1);
    if ((c1 & 0x01) == 0x00) {
        apdu.format = FrameFormat::I;
    } else if (fmt_bits == 0x01) {
        apdu.format = FrameFormat::S;
    } else { // fmt_bits == 0x03
        apdu.format = FrameFormat::U;
    }

    if (apdu.format != FrameFormat::I && length != 4) {
        result.error = ParseError::UnexpectedAsduInSupervisory;
        return result;
    }

    switch (apdu.format) {
        case FrameFormat::I:
            apdu.send_seq = decode_seq(c1, c2);
            apdu.recv_seq = decode_seq(c3, c4);
            if (apdu_total > kHeaderSize) {
                apdu.asdu.assign(bytes.begin() + static_cast<long>(kHeaderSize),
                                 bytes.begin() + static_cast<long>(apdu_total));
            }
            break;
        case FrameFormat::S:
            apdu.recv_seq = decode_seq(c3, c4);
            break;
        case FrameFormat::U:
            apdu.u_function = decode_u_function(c1);
            break;
    }

    result.apdu = std::move(apdu);
    result.consumed = apdu_total;
    return result;
}

std::vector<uint8_t> serialize(const Apdu& apdu) {
    std::vector<uint8_t> control;
    control.reserve(4);

    switch (apdu.format) {
        case FrameFormat::I: {
            encode_seq(control, apdu.send_seq);
            encode_seq(control, apdu.recv_seq);
            break;
        }
        case FrameFormat::S: {
            control.push_back(0x01); // bits0-1 = 01, bits2-7 unused
            control.push_back(0x00);
            encode_seq(control, apdu.recv_seq);
            break;
        }
        case FrameFormat::U: {
            control.push_back(static_cast<uint8_t>(0x03 | encode_u_function(apdu.u_function)));
            control.push_back(0x00);
            control.push_back(0x00);
            control.push_back(0x00);
            break;
        }
    }

    const size_t asdu_size = (apdu.format == FrameFormat::I) ? apdu.asdu.size() : 0;
    const uint8_t length = static_cast<uint8_t>(4 + asdu_size);

    std::vector<uint8_t> out;
    out.reserve(2 + control.size() + asdu_size);
    out.push_back(kStartByte);
    out.push_back(length);
    out.insert(out.end(), control.begin(), control.end());
    if (apdu.format == FrameFormat::I) {
        out.insert(out.end(), apdu.asdu.begin(), apdu.asdu.end());
    }
    return out;
}

} // namespace iec104::apci
