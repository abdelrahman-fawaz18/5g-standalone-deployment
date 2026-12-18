// A bounded series of independent IPv4 datagrams. Neither endpoint echoes input.
#include "sa/socket.hpp"
#include <algorithm>
#include <arpa/inet.h>
#include <cerrno>
#include <cstring>
#include <iostream>
#include <poll.h>
#include <stdexcept>
#include <string_view>
#include <unistd.h>

namespace {
using namespace sa;
constexpr std::array<unsigned, 11> sizes{156, 1399, 1400, 1401, 1455, 1456, 1457, 1499, 1500, 1501, 156};
constexpr unsigned count = 3 * sizes.size();
using Bytes = std::vector<std::uint8_t>;

Bytes payload(const RunId& run, unsigned seq, bool down) {
    const unsigned length = sizes.at((seq - 1) % sizes.size());
    Bytes bytes(length - 28);  // 20 bytes of IPv4, 8 bytes of UDP.
    constexpr std::string_view magic = "SA-MTU1";
    std::copy(magic.begin(), magic.end(), bytes.begin());
    bytes[7] = down ? 'D' : 'U';
    std::copy(run.begin(), run.end(), bytes.begin() + 8);
    bytes[24] = static_cast<std::uint8_t>(seq);
    bytes[26] = static_cast<std::uint8_t>(length >> 8);
    bytes[27] = static_cast<std::uint8_t>(length);
    for (std::size_t i = 28; i < bytes.size(); ++i)
        bytes[i] = static_cast<std::uint8_t>(i + seq);
    return bytes;
}

void run(const Config& c, bool down) {
    if (c.count != count) throw std::invalid_argument("size profile");
    Socket socket(c, down);
    const int fd = socket.descriptor();
    // Socket already connects the UE. Connect the N6 socket to its one known UE peer too.
    if (down) {
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_port = htons(c.remote.port);
        std::memcpy(&addr.sin_addr, c.remote.ipv4.data(), 4);
        if (connect(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0)
            throw std::runtime_error("connect peer");
    }
    const int mode = IP_PMTUDISC_DO;
    if (setsockopt(fd, IPPROTO_IP, IP_MTU_DISCOVER, &mode, sizeof(mode)) != 0)
        throw std::runtime_error("IPv4 DF unavailable");
    Ledger log(c, down ? "mtu-n6" : "mtu-ue");
    log.ready(socket.port());
    pollfd input{STDIN_FILENO, POLLIN, 0};
    char go{};
    if (poll(&input, 1, 15000) != 1 || read(input.fd, &go, 1) != 1 || go != 'G')
        throw std::runtime_error("start barrier");

    std::array<bool, count> seen{};
    Bytes buffer(1501 - 28);
    auto receive = [&](Tick until) {
        while (now() < until && socket.readable_until(until)) {
            auto n = recv(fd, buffer.data(), buffer.size(), MSG_TRUNC);
            const int error = n < 0 ? errno : 0;
            const auto at = now();
            if (error) {
                if (error != EAGAIN && error != EINTR) log.add("socket_error", at, 0, 0, 0, error);
                continue;
            }
            if (n < 28 || static_cast<std::size_t>(n) > buffer.size())
                throw std::runtime_error("size or truncation");
            const unsigned seq = buffer[24];
            if (!seq || seq > count || seen.at(seq - 1))
                throw std::runtime_error("invalid MTU sequence");
            const auto expected = payload(c.run, seq, !down);
            if (!std::equal(buffer.begin(), buffer.begin() + n, expected.begin(), expected.end()))
                throw std::runtime_error("foreign, duplicate or damaged MTU datagram");
            seen[seq - 1] = true;
            log.add("received", at, seq);
        }
    };
    const Tick start = now() + period;
    Tick previous = 0;
    for (unsigned seq = 1; seq <= count; ++seq) {
        const Tick planned = start + (seq - 1) * period;
        receive(planned);
        socket.verify();
        const auto bytes = payload(c.run, seq, down);
        const Tick begin = now();
        if (begin >= planned + period || (previous && begin < previous + period / 2))
            throw std::runtime_error("size sweep scheduling gap");
        auto n = send(fd, bytes.data(), bytes.size(), MSG_NOSIGNAL);
        const int error = n < 0 ? errno : 0;
        previous = now();
        if (!error && static_cast<std::size_t>(n) != bytes.size()) throw std::runtime_error("short UDP send");
        log.add(error ? "send_error" : "sent", previous, seq, planned, begin, error);
    }
    receive(previous + 5 * second);
    socket.verify();
    log.finish(now());
}
}  // namespace

int main(int argc, char** argv) {
    try {
        if (argc != 8) throw std::invalid_argument("missing MTU role");
        const std::string_view role = argv[7];
        if (role != "ue" && role != "n6") throw std::invalid_argument("unknown MTU role");
        run(sa::config(argc - 1, argv, role == "n6"), role == "n6");
    } catch (const std::exception& e) {
        std::cerr << "size sweep: " << e.what() << '\n';
        return 1;
    }
}
