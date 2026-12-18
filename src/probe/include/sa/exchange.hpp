#pragma once

#include "sa/wire.hpp"
#include <optional>

namespace sa {
struct Allowance {
    Peer sender;
    RunId run;
    std::uint64_t last_sequence;
    std::uint64_t expires_ns;  // Exclusive, on the responder's local clock.
};

struct EchoCounts {
    std::uint64_t accepted{}, expired{}, foreign{}, malformed{}, outside_run{};
};

// Return a private copy only when this request belongs to the active trial.
[[nodiscard]] std::optional<Datagram> echo(const Allowance& allow, EchoCounts& counts, Peer source,
                                           const std::uint8_t* data, std::size_t size,
                                           std::uint64_t now_ns) noexcept;

enum class Receipt { unsent, invalid, clock_error, duplicate, timely, late };

struct Slot {
    Datagram request{};
    std::optional<std::uint64_t> sent_ns;
    std::optional<std::uint64_t> first_reply_ns;
};

// The caller records sent_ns only on a successful send and supplies the observed receive time.
[[nodiscard]] Receipt receive(Slot& slot, Peer expected, Peer source, const std::uint8_t* data,
                              std::size_t size, std::uint64_t now_ns) noexcept;
}  // namespace sa
