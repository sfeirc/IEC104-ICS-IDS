// Builds a synthetic IEC 60870-5-104 trace: baseline SCADA polling traffic
// (connection handshake, periodic single-point status reports, occasional
// legitimate breaker commands, keepalives) with 5 deliberately injected
// attacks, one per detector rule, plus a "ground truth" sidecar file (one
// line per record: `<index>,<expected_rule_or_NONE>`) so recall can be
// checked against a known answer instead of eyeballed.
// Usage: generate_dataset <trace.bin> <ground_truth.csv>
#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <functional>
#include <string>
#include <vector>

#include "iec104/apci.hpp"
#include "iec104/asdu.hpp"
#include "iec104/trace_io.hpp"

using iec104::apci::Apdu;
using iec104::apci::FrameFormat;
using iec104::apci::UFunction;
using iec104::asdu::Asdu;
using iec104::trace::Direction;

namespace {

Asdu make_single_point(uint16_t ca, uint32_t ioa, bool on, uint8_t cause) {
    Asdu a;
    a.type_id = iec104::asdu::M_SP_NA_1;
    a.sq = false;
    a.cause = cause;
    a.common_address = ca;
    a.objects = {{ioa, static_cast<uint8_t>(on ? 1 : 0)}}; // SIQ: bit0 = SPI
    return a;
}

Asdu make_single_command(uint16_t ca, uint32_t ioa, bool on, uint8_t cause) {
    Asdu a;
    a.type_id = iec104::asdu::C_SC_NA_1;
    a.sq = false;
    a.cause = cause;
    a.common_address = ca;
    a.objects = {{ioa, static_cast<uint8_t>(on ? 1 : 0)}}; // SCO: bit0 = SCS, S/E = execute
    return a;
}

Asdu make_double_command(uint16_t ca, uint32_t ioa, uint8_t dcs, uint8_t cause) {
    Asdu a;
    a.type_id = iec104::asdu::C_DC_NA_1;
    a.sq = false;
    a.cause = cause;
    a.common_address = ca;
    a.objects = {{ioa, static_cast<uint8_t>(dcs & 0x03)}}; // DCO: bits0-1 = DCS (1=OFF, 2=ON)
    return a;
}

struct Builder {
    std::vector<iec104::trace::Record> records;
    std::vector<std::string> ground_truth;
    uint64_t t_us = 0;
    uint16_t seq_out = 0; // ToOutstation N(S) running counter
    uint16_t seq_in = 0;  // ToController N(S) running counter

    void push(Direction dir, std::vector<uint8_t> bytes, uint64_t dt_us, const std::string& expected_rule) {
        t_us += dt_us;
        records.push_back({t_us, dir, std::move(bytes)});
        ground_truth.push_back(std::to_string(records.size() - 1) + "," + expected_rule);
    }

    void add_u(Direction dir, UFunction fn, uint64_t dt_us, const std::string& expected_rule) {
        Apdu a;
        a.format = FrameFormat::U;
        a.u_function = fn;
        push(dir, iec104::apci::serialize(a), dt_us, expected_rule);
    }

    void add_s(Direction dir, uint16_t recv_seq, uint64_t dt_us, const std::string& expected_rule) {
        Apdu a;
        a.format = FrameFormat::S;
        a.recv_seq = recv_seq;
        push(dir, iec104::apci::serialize(a), dt_us, expected_rule);
    }

    void add_i(Direction dir, const Asdu& content, uint64_t dt_us, const std::string& expected_rule) {
        uint16_t& seq = (dir == Direction::ToOutstation) ? seq_out : seq_in;
        Apdu a;
        a.format = FrameFormat::I;
        a.send_seq = seq;
        seq = static_cast<uint16_t>((seq + 1) % iec104::apci::kSeqModulo);
        a.recv_seq = 0;
        a.asdu = iec104::asdu::serialize(content);
        push(dir, iec104::apci::serialize(a), dt_us, expected_rule);
    }

    // Injects an I-frame with an explicit sequence number that does not
    // follow the builder's own running counter for that direction --
    // simulating a dropped/replayed/injected frame. The counter is resynced
    // to whatever was actually observed, matching what a passive monitor
    // would see after a real desync (it has no way to know what "should"
    // have come next except by comparing consecutive observed frames).
    void add_i_bad_seq(Direction dir, const Asdu& content, uint16_t explicit_seq, uint64_t dt_us,
                        const std::string& expected_rule) {
        uint16_t& seq = (dir == Direction::ToOutstation) ? seq_out : seq_in;
        Apdu a;
        a.format = FrameFormat::I;
        a.send_seq = explicit_seq;
        a.recv_seq = 0;
        a.asdu = iec104::asdu::serialize(content);
        push(dir, iec104::apci::serialize(a), dt_us, expected_rule);
        seq = static_cast<uint16_t>((explicit_seq + 1) % iec104::apci::kSeqModulo);
    }
};

} // namespace

int main(int argc, char** argv) {
    if (argc != 3) {
        std::fprintf(stderr, "usage: %s <trace.bin> <ground_truth.csv>\n", argv[0]);
        return 2;
    }

    Builder b;

    // --- Connection startup handshake, then normal SCADA polling: 2 known
    //     stations (common address 1, 2), periodic M_SP_NA_1 status
    //     reports, S-format acks, two legitimate breaker commands to the
    //     allow-listed objects (100, 101), and periodic TESTFR keepalives
    //     well under the flood threshold. ---
    b.add_u(Direction::ToOutstation, UFunction::StartDtAct, 0, "NONE");
    b.add_u(Direction::ToController, UFunction::StartDtCon, 1000, "NONE");

    for (int round = 0; round < 20; ++round) {
        for (uint16_t ca : {1, 2}) {
            b.add_i(Direction::ToController, make_single_point(ca, 1000 + ca, true, 1 /*periodic*/),
                    5000, "NONE");
        }
        b.add_s(Direction::ToOutstation, static_cast<uint16_t>((round + 1) * 2), 500, "NONE");
        if (round % 10 == 0) {
            b.add_i(Direction::ToOutstation, make_single_command(1, 100, true, 6 /*activation*/),
                    2000, "NONE");
            b.add_i(Direction::ToController, make_single_point(1, 100, true, 7 /*activation con*/),
                    500, "NONE");
        }
        if (round % 7 == 0) {
            b.add_u(Direction::ToOutstation, UFunction::TestFrAct, 3000, "NONE");
            b.add_u(Direction::ToController, UFunction::TestFrCon, 200, "NONE");
        }
    }

    // --- Attack 1: sequence-gap -- an injected/dropped I-frame breaks the
    //     ToOutstation running sequence count. ---
    b.add_i_bad_seq(Direction::ToOutstation, make_single_command(1, 100, false, 6),
                     static_cast<uint16_t>(b.seq_out + 5), 10000, "sequence-gap");

    // --- Attack 2: control-command-to-unexpected-object -- the exact
    //     Industroyer pattern: a protocol-valid C_SC_NA_1 command hitting a
    //     breaker (IOA 4200) that isn't in the allow-list of {100, 101}. ---
    b.add_i(Direction::ToOutstation, make_single_command(1, 4200, true, 6), 8000,
            "control-command-to-unexpected-object");

    // --- Attack 3: unauthorized-common-address -- traffic for a station
    //     (common address 99) never provisioned on this deployment. ---
    b.add_i(Direction::ToController, make_single_point(99, 1, true, 3 /*spontaneous*/), 6000,
            "unauthorized-common-address");

    // --- Attack 4: u-format-flood -- a burst of STARTDT reconnect attempts
    //     far exceeding the 10-per-second threshold. A 2-second gap
    //     precedes it so the sliding window starts clear of the baseline's
    //     own (infrequent, non-anomalous) U-frames. ---
    for (int i = 0; i < 15; ++i) {
        const uint64_t dt = (i == 0) ? 2'000'000 : 20; // 20us apart once started
        b.add_u(Direction::ToOutstation, UFunction::StartDtAct, dt, (i < 10) ? "NONE" : "u-format-flood");
    }

    // --- Attack 5: command-flood -- 10 rapid C_DC_NA_1 commands to the same
    //     allow-listed object (101) from the same station within one
    //     second (threshold is 3/s); a fresh object address vs. the
    //     baseline's (100) keeps this independent of prior history. ---
    for (int i = 0; i < 10; ++i) {
        const std::string expected = (i < 3) ? "NONE" : "command-flood";
        const uint8_t dcs = (i % 2 == 0) ? 2 : 1; // alternate ON/OFF, DCS: 2=ON, 1=OFF
        b.add_i(Direction::ToOutstation, make_double_command(1, 101, dcs, 6), 60 /*60us apart*/, expected);
    }

    iec104::trace::write_trace(argv[1], b.records);

    FILE* gt = std::fopen(argv[2], "w");
    if (!gt) {
        std::fprintf(stderr, "cannot open %s for writing\n", argv[2]);
        return 1;
    }
    for (const auto& line : b.ground_truth) {
        std::fprintf(gt, "%s\n", line.c_str());
    }
    std::fclose(gt);

    const size_t attack_count = static_cast<size_t>(std::count_if(
        b.ground_truth.begin(), b.ground_truth.end(),
        [](const std::string& s) { return s.find(",NONE") == std::string::npos; }));

    std::printf("Wrote %zu records to %s (%zu labeled attacks) and ground truth to %s\n",
                b.records.size(), argv[1], attack_count, argv[2]);
    return 0;
}
