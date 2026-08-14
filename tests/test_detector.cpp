#include <catch2/catch_test_macros.hpp>
#include <algorithm>
#include <chrono>

#include "iec104/detector.hpp"

using namespace iec104::apci;
using namespace iec104::asdu;
using namespace iec104::detector;
using iec104::trace::Direction;

namespace {

Apdu make_i(uint16_t send_seq, const Asdu& content) {
    Apdu a;
    a.format = FrameFormat::I;
    a.send_seq = send_seq;
    a.recv_seq = 0;
    a.asdu = iec104::asdu::serialize(content);
    return a;
}

Apdu make_u(UFunction fn) {
    Apdu a;
    a.format = FrameFormat::U;
    a.u_function = fn;
    return a;
}

Asdu status(uint16_t ca, uint32_t ioa = 1000) {
    Asdu a;
    a.type_id = M_SP_NA_1;
    a.cause = 3;
    a.common_address = ca;
    a.objects = {{ioa, 1}};
    return a;
}

Asdu single_command(uint16_t ca, uint32_t ioa) {
    Asdu a;
    a.type_id = C_SC_NA_1;
    a.cause = 6;
    a.common_address = ca;
    a.objects = {{ioa, 1}};
    return a;
}

bool fired(const std::vector<Alert>& alerts, const std::string& rule) {
    return std::any_of(alerts.begin(), alerts.end(), [&](const Alert& a) { return a.rule == rule; });
}

DetectorConfig base_config() {
    DetectorConfig cfg;
    cfg.allowed_common_addresses = {1, 2};
    cfg.allowed_controllable_objects = {100, 101};
    cfg.max_uframes_per_window = 10;
    cfg.uframe_window = std::chrono::milliseconds(1000);
    cfg.max_commands_per_second_per_object = 3;
    return cfg;
}

} // namespace

TEST_CASE("normal I-frame traffic from a known common address raises no alerts", "[detector]") {
    Iec104Detector d(base_config());
    auto alerts = d.inspect(Direction::ToController, make_i(0, status(1)), std::chrono::steady_clock::now());
    CHECK(alerts.empty());
}

TEST_CASE("sequence-gap does not fire on the very first frame observed on a direction", "[detector]") {
    Iec104Detector d(base_config());
    auto alerts = d.inspect(Direction::ToController, make_i(42, status(1)), std::chrono::steady_clock::now());
    CHECK_FALSE(fired(alerts, "sequence-gap"));
}

TEST_CASE("sequence-gap fires when a send sequence number is skipped", "[detector]") {
    Iec104Detector d(base_config());
    auto t0 = std::chrono::steady_clock::now();
    d.inspect(Direction::ToController, make_i(0, status(1)), t0);
    auto alerts = d.inspect(Direction::ToController, make_i(2, status(1)), t0 + std::chrono::milliseconds(5));
    CHECK(fired(alerts, "sequence-gap"));
}

TEST_CASE("sequence-gap does not fire when the send sequence number increments by exactly 1",
          "[detector]") {
    Iec104Detector d(base_config());
    auto t0 = std::chrono::steady_clock::now();
    d.inspect(Direction::ToController, make_i(0, status(1)), t0);
    auto alerts =
        d.inspect(Direction::ToController, make_i(1, status(1)), t0 + std::chrono::milliseconds(5));
    CHECK_FALSE(fired(alerts, "sequence-gap"));
}

TEST_CASE("sequence numbers are tracked independently per direction", "[detector]") {
    Iec104Detector d(base_config());
    auto t0 = std::chrono::steady_clock::now();
    // Establish both directions' baselines at different sequence numbers.
    d.inspect(Direction::ToOutstation, make_i(0, single_command(1, 100)), t0);
    d.inspect(Direction::ToController, make_i(10, status(1)), t0);
    // Each direction continues its own count by 1; neither should look like a gap.
    auto a1 = d.inspect(Direction::ToOutstation, make_i(1, single_command(1, 100)),
                         t0 + std::chrono::milliseconds(1));
    auto a2 =
        d.inspect(Direction::ToController, make_i(11, status(1)), t0 + std::chrono::milliseconds(2));
    CHECK_FALSE(fired(a1, "sequence-gap"));
    CHECK_FALSE(fired(a2, "sequence-gap"));
}

TEST_CASE("a control command outside the allow-list is flagged (the Industroyer pattern)",
          "[detector]") {
    Iec104Detector d(base_config());
    auto alerts = d.inspect(Direction::ToOutstation, make_i(0, single_command(1, 4200)),
                             std::chrono::steady_clock::now());
    REQUIRE(fired(alerts, "control-command-to-unexpected-object"));
    auto it = std::find_if(alerts.begin(), alerts.end(),
                            [](const Alert& a) { return a.rule == "control-command-to-unexpected-object"; });
    CHECK(it->severity == Severity::Critical);
}

TEST_CASE("a control command to an allow-listed object is not flagged", "[detector]") {
    Iec104Detector d(base_config());
    auto alerts = d.inspect(Direction::ToOutstation, make_i(0, single_command(1, 100)),
                             std::chrono::steady_clock::now());
    CHECK_FALSE(fired(alerts, "control-command-to-unexpected-object"));
}

TEST_CASE("traffic for an unprovisioned common address is flagged", "[detector]") {
    Iec104Detector d(base_config());
    auto alerts =
        d.inspect(Direction::ToController, make_i(0, status(99)), std::chrono::steady_clock::now());
    CHECK(fired(alerts, "unauthorized-common-address"));
}

TEST_CASE("repeated U-frames within the window trip the u-format-flood rule", "[detector]") {
    Iec104Detector d(base_config());
    auto t0 = std::chrono::steady_clock::now();
    bool flood_seen = false;
    for (int i = 0; i < 15; ++i) {
        auto alerts =
            d.inspect(Direction::ToOutstation, make_u(UFunction::StartDtAct), t0 + std::chrono::microseconds(i * 10));
        if (fired(alerts, "u-format-flood")) flood_seen = true;
    }
    CHECK(flood_seen);
}

TEST_CASE("U-frames spaced across separate windows do not trip the flood rule", "[detector]") {
    Iec104Detector d(base_config());
    auto t0 = std::chrono::steady_clock::now();
    for (int i = 0; i < 15; ++i) {
        auto alerts =
            d.inspect(Direction::ToOutstation, make_u(UFunction::TestFrAct), t0 + std::chrono::seconds(i * 2));
        CHECK_FALSE(fired(alerts, "u-format-flood"));
    }
}

TEST_CASE("repeated commands to the same object within a second trip the command-flood rule",
          "[detector]") {
    Iec104Detector d(base_config());
    auto t0 = std::chrono::steady_clock::now();
    bool flood_seen = false;
    for (int i = 0; i < 10; ++i) {
        auto alerts = d.inspect(Direction::ToOutstation, make_i(static_cast<uint16_t>(i), single_command(1, 101)),
                                 t0 + std::chrono::milliseconds(i * 10));
        if (fired(alerts, "command-flood")) flood_seen = true;
    }
    CHECK(flood_seen);
}

TEST_CASE("commands spaced a second apart do not trip the command-flood rule", "[detector]") {
    Iec104Detector d(base_config());
    auto t0 = std::chrono::steady_clock::now();
    for (int i = 0; i < 10; ++i) {
        auto alerts = d.inspect(Direction::ToOutstation, make_i(static_cast<uint16_t>(i), single_command(1, 101)),
                                 t0 + std::chrono::seconds(i * 2));
        CHECK_FALSE(fired(alerts, "command-flood"));
    }
}
