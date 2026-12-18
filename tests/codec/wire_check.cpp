#include "sa/wire.hpp"

#include <cstdlib>
#include <iostream>

using namespace sa;

void check(bool ok, int line) {
    if (!ok) {
        std::cerr << "Wire check failed at line " << line << '\n';
        std::exit(1);
    }
}

#define CHECK(expr) check((expr), __LINE__)

int main() {
    RunId run{};
    for (std::size_t i = 0; i < run.size(); ++i) run[i] = static_cast<std::uint8_t>(i);
    constexpr Peer peer{{10, 62, 0, 10}, 46000};
    CHECK(std::get<Reject>(encode({{}, 1, 0})) == Reject::identity);
    CHECK(std::get<Reject>(encode({run, 0, 0})) == Reject::identity);
    CHECK(std::get<Reject>(decode(nullptr, 128)) == Reject::length);

    for (const auto& id : {Identity{run, 1, 0}, Identity{run, 0x01020304050607feULL, 0x8877665544332211ULL},
                           Identity{run, UINT64_MAX, UINT64_MAX}}) {
        const auto packet = std::get<Datagram>(encode(id));
        const auto* p = packet.data();
        const auto n = packet.size();
        const auto got = std::get<Identity>(match_echo(packet, peer, peer, p, n));
        CHECK(got.run == run && got.sequence == id.sequence && got.sent_ns == id.sent_ns);
        CHECK(std::get<Reject>(match_echo(packet, peer, {{10, 62, 0, 11}, 46000}, p, n)) == Reject::peer);
        CHECK(std::get<Reject>(match_echo(packet, peer, {{10, 62, 0, 10}, 46001}, p, n)) == Reject::peer);
        for (std::size_t size = 0; size < n; ++size)
            CHECK(std::get<Reject>(decode(p, size)) == Reject::length);
        CHECK(std::get<Reject>(decode(p, n + 1)) == Reject::length);
        auto stale = id;
        stale.run[0] ^= 1;
        const auto prior = std::get<Datagram>(encode(stale));
        CHECK(std::get<Reject>(match_echo(packet, peer, peer, prior.data(), n)) == Reject::mismatch);
        for (std::size_t i = 0; i < n; ++i) {
            auto damaged = packet;
            damaged[i] ^= 1;
            CHECK(std::holds_alternative<Reject>(decode(damaged.data(), n)));
        }
        std::cout.write(reinterpret_cast<const char*>(p), static_cast<std::streamsize>(n));
    }

    // Independent Python fixtures include valid CRCs over invalid fields.
    for (auto reason : {Reject::magic, Reject::version, Reject::kind, Reject::reserved, Reject::length,
                        Reject::reserved, Reject::identity, Reject::identity, Reject::content, Reject::checksum}) {
        Datagram input{};
        CHECK(std::cin.read(reinterpret_cast<char*>(input.data()), input.size()).good());
        const auto before = input;
        CHECK(std::get<Reject>(decode(input.data(), input.size())) == reason);
        CHECK(input == before);
    }
    CHECK(std::cin.peek() == std::char_traits<char>::eof());
    CHECK(std::cout.flush().good());
}
