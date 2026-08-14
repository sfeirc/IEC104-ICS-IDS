#include "iec104/asdu.hpp"

namespace iec104::asdu {
namespace {

constexpr size_t kAsduHeaderSize = 6; // type_id + vsq + cot(2) + ca(2)

uint32_t read_ioa(const uint8_t* p) {
    return static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16);
}

void write_ioa(std::vector<uint8_t>& out, uint32_t ioa) {
    out.push_back(static_cast<uint8_t>(ioa & 0xFF));
    out.push_back(static_cast<uint8_t>((ioa >> 8) & 0xFF));
    out.push_back(static_cast<uint8_t>((ioa >> 16) & 0xFF));
}

uint16_t read_ca(const uint8_t* p) {
    return static_cast<uint16_t>(p[0]) | (static_cast<uint16_t>(p[1]) << 8);
}

} // namespace

ParseResult parse(std::span<const uint8_t> bytes) {
    ParseResult result;

    if (bytes.size() < kAsduHeaderSize) {
        result.error = ParseError::TooShort;
        return result;
    }

    Asdu a;
    a.type_id = bytes[0];
    const uint8_t vsq = bytes[1];
    a.sq = (vsq & 0x80) != 0;
    const uint8_t num_objects = vsq & 0x7F;

    const uint8_t cot1 = bytes[2];
    a.cause = cot1 & 0x3F;
    a.test_flag = (cot1 & 0x40) != 0;
    a.negative_flag = (cot1 & 0x80) != 0;
    a.originator_address = bytes[3];
    a.common_address = read_ca(&bytes[4]);

    if (num_objects == 0) {
        result.error = ParseError::InvalidObjectCount;
        return result;
    }

    const uint8_t* p = bytes.data() + kAsduHeaderSize;
    const uint8_t* end = bytes.data() + bytes.size();

    if (a.sq) {
        // Sequence of consecutive addresses: one IOA, then one value byte per object.
        if (static_cast<size_t>(end - p) < 3 + static_cast<size_t>(num_objects)) {
            result.error = ParseError::TruncatedObjects;
            return result;
        }
        const uint32_t base_ioa = read_ioa(p);
        p += 3;
        for (uint8_t i = 0; i < num_objects; ++i) {
            a.objects.push_back(InformationObject{base_ioa + i, *p});
            ++p;
        }
    } else {
        // Sequence of individual addresses: each object repeats its own 3-byte IOA.
        if (static_cast<size_t>(end - p) < 4 * static_cast<size_t>(num_objects)) {
            result.error = ParseError::TruncatedObjects;
            return result;
        }
        for (uint8_t i = 0; i < num_objects; ++i) {
            const uint32_t ioa = read_ioa(p);
            const uint8_t value = p[3];
            a.objects.push_back(InformationObject{ioa, value});
            p += 4;
        }
    }

    result.asdu = std::move(a);
    return result;
}

std::vector<uint8_t> serialize(const Asdu& asdu) {
    std::vector<uint8_t> out;
    out.reserve(kAsduHeaderSize + 4 * asdu.objects.size());

    out.push_back(asdu.type_id);
    const uint8_t vsq = static_cast<uint8_t>((asdu.sq ? 0x80 : 0x00) |
                                              (static_cast<uint8_t>(asdu.objects.size()) & 0x7F));
    out.push_back(vsq);

    uint8_t cot1 = asdu.cause & 0x3F;
    if (asdu.test_flag) cot1 |= 0x40;
    if (asdu.negative_flag) cot1 |= 0x80;
    out.push_back(cot1);
    out.push_back(asdu.originator_address);

    out.push_back(static_cast<uint8_t>(asdu.common_address & 0xFF));
    out.push_back(static_cast<uint8_t>((asdu.common_address >> 8) & 0xFF));

    if (asdu.sq) {
        if (!asdu.objects.empty()) {
            write_ioa(out, asdu.objects.front().address);
            for (const auto& obj : asdu.objects) out.push_back(obj.value);
        }
    } else {
        for (const auto& obj : asdu.objects) {
            write_ioa(out, obj.address);
            out.push_back(obj.value);
        }
    }
    return out;
}

} // namespace iec104::asdu
