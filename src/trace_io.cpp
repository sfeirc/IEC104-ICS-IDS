#include "iec104/trace_io.hpp"

#include <fstream>
#include <stdexcept>

namespace iec104::trace {
namespace {

void write_u64le(std::ofstream& out, uint64_t v) {
    for (int i = 0; i < 8; ++i) {
        out.put(static_cast<char>((v >> (8 * i)) & 0xFF));
    }
}

void write_u16le(std::ofstream& out, uint16_t v) {
    out.put(static_cast<char>(v & 0xFF));
    out.put(static_cast<char>((v >> 8) & 0xFF));
}

uint64_t read_u64le(std::ifstream& in) {
    uint64_t v = 0;
    for (int i = 0; i < 8; ++i) {
        int byte = in.get();
        if (byte == std::char_traits<char>::eof()) throw std::runtime_error("trace: truncated timestamp");
        v |= static_cast<uint64_t>(static_cast<uint8_t>(byte)) << (8 * i);
    }
    return v;
}

uint16_t read_u16le(std::ifstream& in) {
    int lo = in.get();
    int hi = in.get();
    if (lo == std::char_traits<char>::eof() || hi == std::char_traits<char>::eof()) {
        throw std::runtime_error("trace: truncated length");
    }
    return static_cast<uint16_t>((static_cast<uint8_t>(hi) << 8) | static_cast<uint8_t>(lo));
}

} // namespace

void write_trace(const std::string& path, const std::vector<Record>& records) {
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    if (!out) throw std::runtime_error("trace: cannot open '" + path + "' for writing");
    for (const auto& rec : records) {
        write_u64le(out, rec.timestamp_us);
        out.put(static_cast<char>(static_cast<uint8_t>(rec.direction)));
        write_u16le(out, static_cast<uint16_t>(rec.apdu.size()));
        out.write(reinterpret_cast<const char*>(rec.apdu.data()), static_cast<std::streamsize>(rec.apdu.size()));
    }
}

std::vector<Record> read_trace(const std::string& path) {
    std::ifstream in(path, std::ios::binary);
    if (!in) throw std::runtime_error("trace: cannot open '" + path + "' for reading");

    std::vector<Record> records;
    while (in.peek() != std::char_traits<char>::eof()) {
        Record rec{};
        rec.timestamp_us = read_u64le(in);
        int dir_byte = in.get();
        if (dir_byte == std::char_traits<char>::eof()) throw std::runtime_error("trace: truncated direction");
        rec.direction = static_cast<Direction>(static_cast<uint8_t>(dir_byte));
        uint16_t len = read_u16le(in);
        rec.apdu.resize(len);
        if (len > 0) {
            in.read(reinterpret_cast<char*>(rec.apdu.data()), len);
            if (!in) throw std::runtime_error("trace: truncated APDU");
        }
        records.push_back(std::move(rec));
    }
    return records;
}

} // namespace iec104::trace
