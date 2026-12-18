#include "sa/exchange.hpp"

#include <iostream>

using namespace sa;

#define CHECK(expr) do { if (!(expr)) { std::cerr << "Failure at line " << __LINE__ << '\n'; return 1; } } while (false)

int main() {
    constexpr Peer ue{{10, 60, 0, 2}, 50001};
    constexpr Peer server{{10, 62, 0, 10}, 46000};
    constexpr Allowance allow{ue, {7}, 900, 5000};
    EchoCounts counts{};
    const auto request = std::get<Datagram>(encode({allow.run, 1, 12}));
    const auto* p = request.data();
    const auto n = request.size();
    CHECK(!echo(allow, counts, ue, p, n, 5000));
    CHECK(!echo(allow, counts, server, p, n, 42));
    CHECK(!echo(allow, counts, ue, p, n - 1, 42));
    const auto foreign = std::get<Datagram>(encode({{8}, 1, 12}));
    CHECK(!echo(allow, counts, ue, foreign.data(), n, 42));
    const auto extra = std::get<Datagram>(encode({allow.run, 901, 12}));
    CHECK(!echo(allow, counts, ue, extra.data(), n, 42));
    const auto reply = echo(allow, counts, ue, p, n, 4999);
    CHECK(reply && *reply == request);
    CHECK(counts.expired == 1 && counts.foreign == 1 && counts.malformed == 1);
    CHECK(counts.outside_run == 2 && counts.accepted == 1);

    Slot slot{request, std::nullopt, std::nullopt};
    const auto* bytes = reply->data();
    CHECK(receive(slot, server, server, bytes, n, 100) == Receipt::unsent);
    slot.sent_ns = 100;
    CHECK(receive(slot, server, ue, bytes, n, 100) == Receipt::invalid);
    CHECK(receive(slot, server, server, bytes, n, 99) == Receipt::clock_error);
    CHECK(!slot.first_reply_ns);
    CHECK(receive(slot, server, server, bytes, n, 2'000'000'100) == Receipt::timely);
    CHECK(receive(slot, server, server, bytes, n, 2'000'000'101) == Receipt::duplicate);
    CHECK(slot.first_reply_ns == 2'000'000'100);
    Slot late{request, 100, std::nullopt};
    CHECK(receive(late, server, server, bytes, n, 2'000'000'101) == Receipt::late);
    CHECK(late.first_reply_ns == 2'000'000'101);
}
