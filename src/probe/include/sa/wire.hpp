#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <variant>

namespace sa {
using Datagram = std::array<std::uint8_t, 128>;
using RunId = std::array<std::uint8_t, 16>;

struct Identity {
    RunId run;
    std::uint64_t sequence;
    std::uint64_t sent_ns;
};

struct Peer {
    std::array<std::uint8_t, 4> ipv4;  // Octets in wire order.
    std::uint16_t port;               // Host order.
};

enum class Reject { length, magic, version, kind, reserved, checksum, identity, content, peer, mismatch };
using Encoded = std::variant<Datagram, Reject>;
using Parsed = std::variant<Identity, Reject>;

// Periodic probes only. Board records require a separate body validator.
[[nodiscard]] Encoded encode(const Identity& id) noexcept;
[[nodiscard]] Parsed decode(const std::uint8_t* data, std::size_t size) noexcept;
[[nodiscard]] Parsed match_echo(const Datagram& sent, Peer expected, Peer source,
                                const std::uint8_t* data, std::size_t size) noexcept;
}  // namespace sa
