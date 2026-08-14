#pragma once
#include <cstdint>
#include <string>
#include <vector>

// A minimal custom trace format for recorded/synthetic IEC 60870-5-104
// traffic -- NOT a pcap file, deliberately simpler: this project doesn't
// parse Ethernet/IP/TCP framing, only the APCI/ASDU payload carried inside
// a TCP connection on port 2404 (same simplification ICS-Modbus-IDS made).
//
// Because IEC-104 send-sequence-numbers are tracked independently per
// *direction* of a single TCP connection (the controlling station and the
// controlled station each count their own I-frames), and this trace format
// does not carry real IP/TCP framing to derive that from, each record is
// tagged with a logical Direction so the detector can track sequence
// numbers correctly. A real deployment would derive this from the actual
// TCP 5-tuple instead.
//
// Each record is:
//   [8 bytes: little-endian microsecond timestamp since trace start]
//   [1 byte : Direction]
//   [2 bytes: little-endian APDU length N]
//   [N bytes: the raw APCI APDU, as produced by apci::serialize]
namespace iec104::trace {

enum class Direction : uint8_t {
    ToOutstation = 0, // controlling station (SCADA master) -> substation RTU
    ToController = 1, // substation RTU -> controlling station (SCADA master)
};

struct Record {
    uint64_t timestamp_us;
    Direction direction;
    std::vector<uint8_t> apdu;
};

void write_trace(const std::string& path, const std::vector<Record>& records);
std::vector<Record> read_trace(const std::string& path);

} // namespace iec104::trace
