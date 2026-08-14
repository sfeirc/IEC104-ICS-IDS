// Replays a recorded/synthetic IEC 60870-5-104 trace through the parser and
// detector, printing every alert. If a ground-truth CSV is given (as
// produced by generate_dataset), also scores detection recall against it
// instead of just eyeballing the output.
#include <algorithm>
#include <chrono>
#include <cstdio>
#include <fstream>
#include <string>
#include <unordered_map>

#include "iec104/apci.hpp"
#include "iec104/asdu.hpp"
#include "iec104/detector.hpp"
#include "iec104/trace_io.hpp"

namespace {

const char* severity_name(iec104::detector::Severity s) {
    switch (s) {
        case iec104::detector::Severity::Info: return "INFO";
        case iec104::detector::Severity::Warning: return "WARN";
        case iec104::detector::Severity::Critical: return "CRIT";
    }
    return "?";
}

std::unordered_map<size_t, std::string> load_ground_truth(const std::string& path) {
    std::unordered_map<size_t, std::string> gt;
    std::ifstream in(path);
    std::string line;
    while (std::getline(in, line)) {
        if (line.empty()) continue;
        auto comma = line.find(',');
        if (comma == std::string::npos) continue;
        size_t idx = std::stoul(line.substr(0, comma));
        gt[idx] = line.substr(comma + 1);
    }
    return gt;
}

iec104::detector::DetectorConfig demo_config() {
    iec104::detector::DetectorConfig cfg;
    cfg.allowed_common_addresses = {1, 2};
    cfg.allowed_controllable_objects = {100, 101};
    cfg.max_uframes_per_window = 10;
    cfg.uframe_window = std::chrono::milliseconds(1000);
    cfg.max_commands_per_second_per_object = 3;
    return cfg;
}

} // namespace

int main(int argc, char** argv) {
    if (argc < 2) {
        std::fprintf(stderr, "usage: %s <trace.bin> [ground_truth.csv]\n", argv[0]);
        return 2;
    }

    auto records = iec104::trace::read_trace(argv[1]);
    std::unordered_map<size_t, std::string> ground_truth;
    bool scoring = argc >= 3;
    if (scoring) ground_truth = load_ground_truth(argv[2]);

    iec104::detector::Iec104Detector detector(demo_config());

    int true_positive = 0, false_negative = 0, false_positive = 0, true_negative = 0;
    int parse_errors = 0;

    for (size_t i = 0; i < records.size(); ++i) {
        const auto& rec = records[i];
        auto parsed = iec104::apci::parse(rec.apdu);
        if (!parsed.apdu) {
            ++parse_errors;
            std::printf("[%zu] PARSE ERROR\n", i);
            continue;
        }

        auto now = std::chrono::steady_clock::time_point(std::chrono::microseconds(rec.timestamp_us));
        auto alerts = detector.inspect(rec.direction, *parsed.apdu, now);

        for (const auto& alert : alerts) {
            std::printf("[%zu] %s %-32s ca=%5u : %s\n", i, severity_name(alert.severity),
                        alert.rule.c_str(), alert.common_address, alert.message.c_str());
        }

        if (scoring) {
            auto it = ground_truth.find(i);
            const std::string expected = (it != ground_truth.end()) ? it->second : "NONE";
            const bool expected_attack = expected != "NONE";
            const bool fired_expected_rule =
                std::any_of(alerts.begin(), alerts.end(),
                            [&](const auto& a) { return a.rule == expected; });

            if (expected_attack && fired_expected_rule) ++true_positive;
            else if (expected_attack && !fired_expected_rule) ++false_negative;
            else if (!expected_attack && !alerts.empty()) ++false_positive;
            else ++true_negative;
        }
    }

    std::printf("\n=== Summary ===\n");
    std::printf("Records: %zu (parse errors: %d)\n", records.size(), parse_errors);
    if (scoring) {
        std::printf("True positives:  %d\n", true_positive);
        std::printf("False negatives: %d\n", false_negative);
        std::printf("False positives: %d\n", false_positive);
        std::printf("True negatives:  %d\n", true_negative);
        const int total_attacks = true_positive + false_negative;
        if (total_attacks > 0) {
            std::printf("Recall: %.1f%%\n", 100.0 * true_positive / total_attacks);
        }
    }
    return 0;
}
