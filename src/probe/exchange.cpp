#include "sa/exchange.hpp"

#include <algorithm>

namespace sa {
std::optional<Datagram> echo(const Allowance& allow, EchoCounts& counts, Peer source,
                             const std::uint8_t* data, std::size_t size, std::uint64_t now_ns) noexcept {
    if (now_ns >= allow.expires_ns) {
        ++counts.expired;
        return std::nullopt;
    }
    if (source.ipv4 != allow.sender.ipv4 || source.port != allow.sender.port) {
        ++counts.foreign;
        return std::nullopt;
    }
    const auto parsed = decode(data, size);
    const auto* id = std::get_if<Identity>(&parsed);
    if (!id) {
        ++counts.malformed;
        return std::nullopt;
    }
    if (id->run != allow.run || id->sequence > allow.last_sequence) {
        ++counts.outside_run;
        return std::nullopt;
    }
    Datagram reply{};
    std::copy_n(data, reply.size(), reply.begin());
    ++counts.accepted;
    return reply;
}

Receipt receive(Slot& slot, Peer expected, Peer source, const std::uint8_t* data,
                std::size_t size, std::uint64_t now_ns) noexcept {
    if (!slot.sent_ns) return Receipt::unsent;
    const auto parsed = match_echo(slot.request, expected, source, data, size);
    if (std::holds_alternative<Reject>(parsed)) return Receipt::invalid;
    if (now_ns < *slot.sent_ns) return Receipt::clock_error;
    if (slot.first_reply_ns) return Receipt::duplicate;
    slot.first_reply_ns = now_ns;
    constexpr std::uint64_t deadline_ns = 2'000'000'000;
    return now_ns - *slot.sent_ns <= deadline_ns ? Receipt::timely : Receipt::late;
}
}  // namespace sa
