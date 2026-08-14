#pragma once
#include <chrono>
#include <cstdint>
#include <set>
#include <string>
#include <unordered_map>
#include <vector>

#include "iec104/apci.hpp"
#include "iec104/asdu.hpp"
#include "iec104/trace_io.hpp"

// A small, rule-based anomaly detector for IEC 60870-5-104 traffic. Each
// rule is tied to a documented ICS attack pattern -- most directly,
// Industroyer/CrashOverride's use of protocol-valid IEC-104 control commands
// against substation breakers in the December 2016 Kyiv blackout (see
// README for citations). Like ICS-Modbus-IDS, this is deliberately
// explainable rather than an opaque ML anomaly score: every alert names the
// exact rule that fired and why.
namespace iec104::detector {

enum class Severity { Info, Warning, Critical };

struct Alert {
    Severity severity;
    std::string rule;    // stable machine-readable rule id, e.g. "sequence-gap"
    std::string message; // human-readable explanation
    uint16_t common_address = 0;
};

struct DetectorConfig {
    // Common addresses (stations) this deployment expects to see traffic
    // for. Empty set = don't check (allow all), same convention as
    // ICS-Modbus-IDS's allowed_unit_ids.
    std::set<uint16_t> allowed_common_addresses;

    // Information object addresses that are legitimately controllable via
    // C_SC_NA_1/C_DC_NA_1 (e.g. the breakers this deployment is actually
    // meant to operate). Empty set = don't check (allow all).
    std::set<uint32_t> allowed_controllable_objects;

    // U-format (STARTDT/STOPDT/TESTFR) flood heuristic: more than this many
    // U-frames within `uframe_window` is flagged as handshake abuse /
    // reconnect storming.
    int max_uframes_per_window = 10;
    std::chrono::milliseconds uframe_window{1000};

    // Command flood heuristic: more than this many C_SC_NA_1/C_DC_NA_1
    // commands per second to the same (common address, information object
    // address) pair is flagged.
    int max_commands_per_second_per_object = 3;
};

class Iec104Detector {
public:
    explicit Iec104Detector(DetectorConfig cfg);

    std::vector<Alert> inspect(trace::Direction direction, const apci::Apdu& apdu,
                                std::chrono::steady_clock::time_point now);

private:
    DetectorConfig cfg_;

    struct SeqState {
        bool have_last = false;
        uint16_t last_seq = 0;
    };
    // One independent sequence-number tracker per direction: IEC-104 send
    // sequence numbers are per-direction, per-connection.
    SeqState seq_state_[2];

    std::vector<std::chrono::steady_clock::time_point> uframe_history_;
    std::unordered_map<uint64_t, std::vector<std::chrono::steady_clock::time_point>> command_history_;
};

} // namespace iec104::detector
