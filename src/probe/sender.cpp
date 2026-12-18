#include "sa/socket.hpp"
#include <algorithm>
#include <cerrno>
#include <iostream>
#include <poll.h>
#include <stdexcept>
#include <unistd.h>

namespace {
using namespace sa;

void barrier() {
    pollfd input{STDIN_FILENO, POLLIN, 0};
    char go{};
    if (poll(&input, 1, 15000) != 1 || ::read(input.fd, &go, 1) != 1 || go != 'G')
        throw std::runtime_error("start barrier");
}

void run(const Config& c) {
    Socket socket(c, false);
    Ledger log(c, "sender");
    std::vector<Slot> slots(c.count);
    log.ready(socket.port());
    barrier();
    socket.verify();
    Tick highest = 0, previous = 0;
    const auto start = now() + period;
    std::cerr << "plan_ns=" << start << '\n';
    auto cutoff = start + (c.count - 1) * period + 5 * second;

    auto collect = [&](Tick stop) {
        while (now() < stop && socket.readable_until(stop)) {
            const Packet p = socket.read();
            if (p.time > cutoff) break;
            if (p.error) {
                if (p.error != EAGAIN && p.error != EINTR)
                    log.add("socket_error", p.time, 0, 0, 0, p.error);
                continue;
            }
            auto parsed = decode(p.data.data(), p.size);
            auto id = std::get_if<Identity>(&parsed);
            if (!id || id->sequence > c.count || id->run != c.run) {
                log.add("invalid", p.time);
                continue;
            }
            const Tick seq = id->sequence;
            const auto result = receive(slots.at(seq - 1), c.remote, p.source,
                                        p.data.data(), p.size, p.time);
            if (result == Receipt::clock_error) throw std::runtime_error("clock reversed");
            if (result == Receipt::invalid || result == Receipt::unsent) {
                log.add("invalid", p.time);
            } else if (result == Receipt::duplicate) {
                log.add("duplicate", p.time, seq, 0, id->sent_ns);
            } else {
                log.add(result == Receipt::timely ? "timely" : "late", p.time, seq,
                        0, id->sent_ns, 0, seq < highest);
                highest = std::max(highest, seq);
            }
        }
    };
    for (Tick seq = 1; seq <= c.count; ++seq) {
        const Tick plan = start + (seq - 1) * period;
        collect(plan);
        socket.verify();
        const Tick wire = now();
        if (wire >= plan + period || (previous && wire - previous < period / 2)) {
            log.add("miss", wire, seq, plan);
            continue;
        }
        auto& slot = slots.at(seq - 1);
        slot.request = std::get<Datagram>(encode({c.run, seq, wire}));
        const int error = socket.send(slot.request, nullptr, previous);
        if (!error) slot.sent_ns = previous;
        log.add(error ? "send_error" : "sent", previous, seq, plan, wire, error);
        cutoff = std::max(cutoff, previous + 5 * second);
    }
    collect(cutoff);
    socket.verify();
    log.finish(now());
}
}  // namespace

int main(int argc, char** argv) {
    try {
        run(sa::config(argc, argv, false));
    } catch (const std::exception& e) {
        std::cerr << "sender: " << e.what() << '\n';
        return 1;
    }
}
