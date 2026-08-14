#pragma once
#include <cstdint>
#include <optional>
#include <span>
#include <vector>

// IEC 60870-5-104 APCI (Application Protocol Control Information) framing.
// Every APDU on the wire starts with:
//   [1 byte : start byte, always 0x68]
//   [1 byte : length L = size of everything that follows (4 control bytes +
//             ASDU), i.e. total APDU size on the wire is 2 + L]
//   [4 bytes: control field, format depends on the low bits of octet 1]
// then, only for I-format, an ASDU payload of L-4 bytes.
//
// Multi-byte fields in IEC 60870-5-104 are transmitted low-order octet
// first (little-endian), unlike Modbus TCP's big-endian MBAP header.
namespace iec104::apci {

constexpr uint8_t kStartByte = 0x68;
constexpr size_t kHeaderSize = 6; // start byte + length byte + 4 control bytes
constexpr uint16_t kSeqModulo = 32768; // sequence numbers are mod 2^15

enum class FrameFormat { I, S, U };

// U-format (unnumbered control) function, decoded from control octet 1 bits
// 2-7 (three 2-bit subfields: STARTDT, STOPDT, TESTFR; each subfield encodes
// 01 = ACT (activation) or 10 = CON (confirmation)).
enum class UFunction : uint8_t {
    StartDtAct,
    StartDtCon,
    StopDtAct,
    StopDtCon,
    TestFrAct,
    TestFrCon,
    Unknown, // no recognized subfield was set (malformed/reserved control field)
};

struct Apdu {
    FrameFormat format = FrameFormat::I;

    // I-format: 15-bit send sequence number N(S), the count of I-frames this
    // sender has sent on this connection so far.
    uint16_t send_seq = 0;
    // I-format and S-format: 15-bit receive sequence number N(R), acking the
    // number of I-frames this sender has *received* so far.
    uint16_t recv_seq = 0;

    // U-format only.
    UFunction u_function = UFunction::Unknown;

    // I-format only: the ASDU payload bytes (see asdu.hpp), exactly L-4 bytes.
    std::vector<uint8_t> asdu;
};

enum class ParseError {
    TooShort,                  // fewer than kHeaderSize bytes available
    BadStartByte,               // byte 0 != 0x68
    LengthMismatch,             // L < 4, or fewer than 2+L bytes available
    UnexpectedAsduInSupervisory, // S- or U-format frame with L != 4 (neither
                                 // format carries an ASDU; extra bytes are malformed)
};

struct ParseResult {
    std::optional<Apdu> apdu;
    std::optional<ParseError> error;
    // Total bytes consumed from the front of the input on success (2 + L).
    // Trailing bytes (e.g. the start of the next APDU on the stream) are
    // left untouched, mirroring modbus::parse's behavior in ICS-Modbus-IDS.
    size_t consumed = 0;
};

// Parses one APDU from the front of `bytes`.
ParseResult parse(std::span<const uint8_t> bytes);

// Re-serializes an Apdu back to wire bytes. Recomputes the length byte from
// the format and (for I-format) asdu.size() rather than trusting anything
// the caller set directly.
std::vector<uint8_t> serialize(const Apdu& apdu);

} // namespace iec104::apci
