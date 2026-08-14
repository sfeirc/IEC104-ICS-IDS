#pragma once
#include <cstdint>
#include <optional>
#include <span>
#include <vector>

// ASDU (Application Service Data Unit), carried only inside I-format APCI
// frames. Wire layout:
//   [1 byte : type ID]
//   [1 byte : variable structure qualifier (VSQ) -- bit7 = SQ, bits0-6 = count]
//   [2 bytes: cause of transmission (COT) -- octet1: bits0-5 = cause,
//             bit6 = test, bit7 = P/N; octet2 = originator address]
//   [2 bytes: common address of ASDU (CA), low byte first]
//   [information objects...]
// Each information object here (scoped to the 3 type IDs below) is:
//   [3 bytes: information object address (IOA), low byte first]
//   [1 byte : value/qualifier -- SIQ, SCO, or DCO depending on type ID]
// If SQ=0 ("sequence of individual addresses"), every object repeats its own
// 3-byte IOA. If SQ=1 ("sequence of consecutive addresses"), only the first
// object carries an IOA and subsequent objects are IOA+1, IOA+2, ... with
// just their 1-byte value following.
//
// Honest scope: only the 3 type IDs relevant to the Industroyer attack
// pattern are implemented (see README). The information-object value is
// fixed at 1 byte, which is correct for SIQ/SCO/DCO but not for IEC-104 types
// that carry multi-byte values (e.g. scaled measured values) -- those are
// out of scope.
namespace iec104::asdu {

enum TypeId : uint8_t {
    M_SP_NA_1 = 1,   // single-point information (breaker/switch status report)
    C_SC_NA_1 = 45,  // single command (breaker/switch control -- Industroyer's target)
    C_DC_NA_1 = 46,  // double command
};

struct InformationObject {
    uint32_t address = 0; // 24-bit IOA, 0..0xFFFFFF
    uint8_t value = 0;    // raw SIQ / SCO / DCO byte
};

struct Asdu {
    uint8_t type_id = 0;
    bool sq = false;              // structure qualifier
    uint8_t cause = 0;             // low 6 bits of COT octet 1
    bool test_flag = false;
    bool negative_flag = false;
    uint8_t originator_address = 0;
    uint16_t common_address = 0;
    std::vector<InformationObject> objects;
};

enum class ParseError {
    TooShort,           // fewer than 6 header bytes
    InvalidObjectCount, // VSQ declares 0 objects
    TruncatedObjects,   // declared object count needs more bytes than are available
};

struct ParseResult {
    std::optional<Asdu> asdu;
    std::optional<ParseError> error;
};

ParseResult parse(std::span<const uint8_t> bytes);
std::vector<uint8_t> serialize(const Asdu& asdu);

inline bool is_command(uint8_t type_id) {
    return type_id == C_SC_NA_1 || type_id == C_DC_NA_1;
}

} // namespace iec104::asdu
