#include <catch2/catch_test_macros.hpp>
#include <cstdio>

#include "iec104/trace_io.hpp"

using namespace iec104::trace;

TEST_CASE("trace round-trips through disk", "[trace_io]") {
    std::vector<Record> original = {
        {0, Direction::ToOutstation, {0x68, 0x04, 0x07, 0x00, 0x00, 0x00}},
        {1000, Direction::ToController, {0x68, 0x06, 0x0A, 0x00, 0x06, 0x00, 0xDE, 0xAD}},
        {2500, Direction::ToOutstation, {}}, // zero-length APDU is a degenerate but legal case here
    };

    const std::string path = "/tmp/iec104_ics_ids_test_trace.bin";
    write_trace(path, original);
    auto loaded = read_trace(path);
    std::remove(path.c_str());

    REQUIRE(loaded.size() == original.size());
    for (size_t i = 0; i < original.size(); ++i) {
        CHECK(loaded[i].timestamp_us == original[i].timestamp_us);
        CHECK(loaded[i].direction == original[i].direction);
        CHECK(loaded[i].apdu == original[i].apdu);
    }
}

TEST_CASE("reading a nonexistent trace throws", "[trace_io][errors]") {
    CHECK_THROWS_AS(read_trace("/tmp/this_file_should_not_exist_iec104_ics_ids.bin"), std::runtime_error);
}
