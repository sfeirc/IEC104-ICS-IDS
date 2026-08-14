#include "iec104/detector.hpp"

#include <algorithm>

namespace iec104::detector {
namespace {

uint64_t make_key(uint16_t common_address, uint32_t ioa) {
    return (static_cast<uint64_t>(common_address) << 32) | ioa;
}

} // namespace

Iec104Detector::Iec104Detector(DetectorConfig cfg) : cfg_(std::move(cfg)) {}

std::vector<Alert> Iec104Detector::inspect(trace::Direction direction, const apci::Apdu& apdu,
                                            std::chrono::steady_clock::time_point now) {
    std::vector<Alert> alerts;

    // --- Rule: u-format-flood -------------------------------------------
    // Excessive STARTDT/STOPDT/TESTFR U-frames in a short window looks like
    // connection-handshake abuse or reconnect storming, not normal SCADA
    // polling (which handshakes once and then keeps a long-lived session).
    if (apdu.format == apci::FrameFormat::U) {
        uframe_history_.push_back(now);
        while (!uframe_history_.empty() && now - uframe_history_.front() > cfg_.uframe_window) {
            uframe_history_.erase(uframe_history_.begin());
        }
        if (static_cast<int>(uframe_history_.size()) > cfg_.max_uframes_per_window) {
            alerts.push_back({Severity::Warning, "u-format-flood",
                "Excessive U-format frames (" + std::to_string(uframe_history_.size()) +
                    " within " + std::to_string(cfg_.uframe_window.count()) +
                    "ms): possible connection-handshake abuse or reconnect storming",
                0});
        }
    }

    if (apdu.format != apci::FrameFormat::I) {
        return alerts;
    }

    // --- Rule: sequence-gap -----------------------------------------------
    // I-frame send sequence numbers must increment by exactly 1 (mod 2^15)
    // per direction, per connection. A gap (or a reset/rewind) means a
    // dropped/injected frame, a replayed session, or a desynced/spoofed
    // endpoint -- checked before the first-ever frame on a direction, which
    // has no baseline yet and is never flagged.
    SeqState& seq = seq_state_[static_cast<int>(direction)];
    if (seq.have_last) {
        const uint16_t expected = static_cast<uint16_t>((seq.last_seq + 1) % apci::kSeqModulo);
        if (apdu.send_seq != expected) {
            alerts.push_back({Severity::Critical, "sequence-gap",
                "I-frame send-sequence-number " + std::to_string(apdu.send_seq) + " is not the expected " +
                    std::to_string(expected) + " (previous was " + std::to_string(seq.last_seq) +
                    "): replay, dropped/injected frame, or a desynced/spoofed session",
                0});
        }
    }
    seq.last_seq = apdu.send_seq;
    seq.have_last = true;

    auto parsed = asdu::parse(apdu.asdu);
    if (!parsed.asdu) {
        return alerts; // malformed ASDU: nothing further to check safely
    }
    const asdu::Asdu& a = *parsed.asdu;

    // --- Rule: unauthorized-common-address ---------------------------------
    // Analogue of ICS-Modbus-IDS's unknown-unit-id: traffic addressed to/from
    // a station outside the configured allow-list.
    if (!cfg_.allowed_common_addresses.empty() && !cfg_.allowed_common_addresses.count(a.common_address)) {
        alerts.push_back({Severity::Critical, "unauthorized-common-address",
            "ASDU common address " + std::to_string(a.common_address) +
                " is outside the configured allow-list: unprovisioned/rogue station or address spoofing",
            a.common_address});
    }

    // --- Rule: control-command-to-unexpected-object -------------------------
    // The exact Industroyer pattern: a protocol-valid C_SC_NA_1/C_DC_NA_1
    // command targeting a breaker/switch that isn't in the configured set of
    // legitimately controllable objects.
    if (asdu::is_command(a.type_id) && !cfg_.allowed_controllable_objects.empty()) {
        for (const auto& obj : a.objects) {
            if (!cfg_.allowed_controllable_objects.count(obj.address)) {
                alerts.push_back({Severity::Critical, "control-command-to-unexpected-object",
                    "Control command (type " + std::to_string(a.type_id) + ") targets information object " +
                        std::to_string(obj.address) +
                        ", which is outside the allow-list of legitimate controllable objects -- "
                        "the Industroyer pattern: a valid-looking command hitting a breaker it shouldn't",
                    a.common_address});
            }
        }
    }

    // --- Rule: command-flood -------------------------------------------------
    // More than N commands/second to the same (common address, object)
    // fits a compromised master or fuzzing scenario.
    if (asdu::is_command(a.type_id)) {
        for (const auto& obj : a.objects) {
            const auto key = make_key(a.common_address, obj.address);
            auto& history = command_history_[key];
            history.push_back(now);
            while (!history.empty() && now - history.front() > std::chrono::seconds(1)) {
                history.erase(history.begin());
            }
            if (static_cast<int>(history.size()) > cfg_.max_commands_per_second_per_object) {
                alerts.push_back({Severity::Warning, "command-flood",
                    "Command rate to information object " + std::to_string(obj.address) + " (" +
                        std::to_string(history.size()) +
                        " commands/s) exceeds the configured threshold: compromised master or fuzzing",
                    a.common_address});
            }
        }
    }

    return alerts;
}

} // namespace iec104::detector
