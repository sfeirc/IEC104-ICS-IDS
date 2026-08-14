#include <benchmark/benchmark.h>

#include "iec104/detector.hpp"

using namespace iec104::apci;
using namespace iec104::asdu;
using namespace iec104::detector;
using iec104::trace::Direction;

namespace {

// Same hand-computed I-frame as test_apci.cpp: N(S)=5, N(R)=3, ASDU = a
// M_SP_NA_1 single information object (common address 1, IOA 1001, value 1).
Asdu demo_asdu() {
    Asdu a;
    a.type_id = M_SP_NA_1;
    a.cause = 3;
    a.common_address = 1;
    a.objects = {{1001, 1}};
    return a;
}

Apdu demo_apdu() {
    Apdu a;
    a.format = FrameFormat::I;
    a.send_seq = 5;
    a.recv_seq = 3;
    a.asdu = iec104::asdu::serialize(demo_asdu());
    return a;
}

DetectorConfig demo_config() {
    DetectorConfig cfg;
    cfg.allowed_common_addresses = {1, 2};
    cfg.allowed_controllable_objects = {100, 101};
    return cfg;
}

} // namespace

static void BM_ParseApci(benchmark::State& state) {
    auto bytes = iec104::apci::serialize(demo_apdu());
    for (auto _ : state) {
        auto result = iec104::apci::parse(bytes);
        benchmark::DoNotOptimize(result);
    }
    state.SetItemsProcessed(state.iterations());
}
BENCHMARK(BM_ParseApci);

static void BM_ParseAsdu(benchmark::State& state) {
    auto bytes = iec104::asdu::serialize(demo_asdu());
    for (auto _ : state) {
        auto result = iec104::asdu::parse(bytes);
        benchmark::DoNotOptimize(result);
    }
    state.SetItemsProcessed(state.iterations());
}
BENCHMARK(BM_ParseAsdu);

static void BM_SerializeApciRoundTrip(benchmark::State& state) {
    auto apdu = demo_apdu();
    for (auto _ : state) {
        auto bytes = iec104::apci::serialize(apdu);
        benchmark::DoNotOptimize(bytes);
    }
    state.SetItemsProcessed(state.iterations());
}
BENCHMARK(BM_SerializeApciRoundTrip);

static void BM_DetectorInspectBenign(benchmark::State& state) {
    Iec104Detector detector(demo_config());
    auto apdu = demo_apdu();
    auto now = std::chrono::steady_clock::now();
    for (auto _ : state) {
        auto alerts = detector.inspect(Direction::ToController, apdu, now);
        benchmark::DoNotOptimize(alerts);
        now += std::chrono::microseconds(1);
    }
    state.SetItemsProcessed(state.iterations());
}
BENCHMARK(BM_DetectorInspectBenign);

static void BM_ParseThenInspect_EndToEnd(benchmark::State& state) {
    Iec104Detector detector(demo_config());
    auto bytes = iec104::apci::serialize(demo_apdu());
    auto now = std::chrono::steady_clock::now();
    for (auto _ : state) {
        auto parsed = iec104::apci::parse(bytes);
        auto alerts = detector.inspect(Direction::ToController, *parsed.apdu, now);
        benchmark::DoNotOptimize(alerts);
        now += std::chrono::microseconds(1);
    }
    state.SetItemsProcessed(state.iterations());
}
BENCHMARK(BM_ParseThenInspect_EndToEnd);

BENCHMARK_MAIN();
