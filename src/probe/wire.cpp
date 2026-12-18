#include "sa/wire.hpp"

#include <algorithm>

namespace sa {
namespace {
constexpr std::array<std::uint8_t, 4> magic{'5', 'G', 'S', 'A'};
constexpr std::size_t body = 48;
constexpr std::size_t crc_offset = 44;
static_assert(Datagram{}.size() - body == 80);

template <typename UInt>
void put(std::uint8_t* out, UInt value) noexcept {
    for (auto i = sizeof(UInt); i > 0; --i) {
        out[i - 1] = static_cast<std::uint8_t>(value);
        value >>= 8;
    }
}

template <typename UInt>
UInt get(const std::uint8_t* in) noexcept {
    UInt value = 0;
    for (std::size_t i = 0; i < sizeof(UInt); ++i)
        value = static_cast<UInt>((value << 8) | in[i]);
    return value;
}

std::uint32_t checksum(const Datagram& packet) noexcept {
    std::uint32_t crc = 0xffffffffU;
    for (auto byte : packet) {
        crc ^= byte;
        for (unsigned bit = 0; bit < 8; ++bit)
            crc = (crc >> 1) ^ ((crc & 1U) ? 0xedb88320U : 0U);
    }
    return crc ^ 0xffffffffU;
}

bool valid(const Identity& id) noexcept {
    return id.sequence != 0 && id.run != RunId{};
}
}  // namespace

Encoded encode(const Identity& id) noexcept {
    if (!valid(id)) return Reject::identity;
    Datagram packet{};
    std::copy(magic.begin(), magic.end(), packet.begin());
    packet[4] = 1;
    packet[5] = 1;
    std::copy(id.run.begin(), id.run.end(), packet.begin() + 8);
    put(packet.data() + 24, id.sequence);
    put(packet.data() + 32, id.sent_ns);
    put<std::uint16_t>(packet.data() + 40, 80);
    for (std::size_t i = body; i < packet.size(); ++i)
        packet[i] = static_cast<std::uint8_t>(id.sequence + (i - body));
    put(packet.data() + crc_offset, checksum(packet));
    return packet;
}

Parsed decode(const std::uint8_t* data, std::size_t size) noexcept {
    if (!data || size != Datagram{}.size()) return Reject::length;
    if (!std::equal(magic.begin(), magic.end(), data)) return Reject::magic;
    if (data[4] != 1) return Reject::version;
    if (data[5] != 1) return Reject::kind;
    if (data[6] || data[7] || data[42] || data[43]) return Reject::reserved;
    if (get<std::uint16_t>(data + 40) != 80) return Reject::length;

    Datagram copy{};
    std::copy_n(data, size, copy.begin());
    std::fill_n(copy.begin() + crc_offset, 4, 0);
    if (checksum(copy) != get<std::uint32_t>(data + crc_offset)) return Reject::checksum;

    Identity id{};
    std::copy_n(data + 8, id.run.size(), id.run.begin());
    id.sequence = get<std::uint64_t>(data + 24);
    id.sent_ns = get<std::uint64_t>(data + 32);
    if (!valid(id)) return Reject::identity;
    for (std::size_t i = body; i < size; ++i)
        if (data[i] != static_cast<std::uint8_t>(id.sequence + (i - body))) return Reject::content;
    return id;
}

Parsed match_echo(const Datagram& sent, Peer expected, Peer source,
                  const std::uint8_t* data, std::size_t size) noexcept {
    if (expected.ipv4 != source.ipv4 || expected.port != source.port) return Reject::peer;
    auto result = decode(data, size);
    if (std::holds_alternative<Reject>(result)) return result;
    if (!std::equal(sent.begin(), sent.end(), data)) return Reject::mismatch;
    return result;
}
}  // namespace sa
