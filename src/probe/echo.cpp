#include "sa/socket.hpp"
#include <algorithm>
#include <cerrno>
#include <iostream>

namespace {
using namespace sa;

void run(const Config& c) {
    Socket socket(c, true);
    Ledger log(c, "echo");
    EchoCounts counts{};
    std::vector<bool> seen(c.count);
    Tick last = now(), budget = 4 * second, replies = 0;
    const Allowance allow{c.remote, c.run, c.count, last + c.count * period + 10 * second};
    log.ready(socket.port());
    while (now() < allow.expires_ns && socket.readable_until(allow.expires_ns)) {
        const Packet p = socket.read();
        if (p.error) {
            if (p.error != EAGAIN && p.error != EINTR)
                log.add("socket_error", p.time, 0, 0, 0, p.error);
            continue;
        }
        const auto before = counts;
        const auto reply = echo(allow, counts, p.source, p.data.data(), p.size, p.time);
        if (!reply) {
            const char* reason = counts.foreign != before.foreign ? "foreign" :
                counts.malformed != before.malformed ? "malformed" :
                counts.expired != before.expired ? "expired" : "outside_run";
            log.add(reason, p.time);
            continue;
        }
        const auto id = std::get<Identity>(decode(reply->data(), reply->size()));
        const auto seq = id.sequence;
        log.add(seen.at(seq - 1) ? "repeat" : "received", p.time, seq, 0, id.sent_ns);
        seen[seq - 1] = true;
        budget = std::min(4 * second, budget + (p.time - last) * 20);
        last = p.time;
        if (budget < second || replies >= c.count * 2 + 4) {
            log.add("limited", now(), seq, 0, id.sent_ns);
            continue;
        }
        socket.verify();
        if (now() >= allow.expires_ns) {
            log.add("expired", now());
            break;
        }
        budget -= second;
        ++replies;
        Tick at{};
        const int error = socket.send(*reply, &p.source, at);
        log.add(error ? "echo_error" : "echoed", at, seq, 0, id.sent_ns, error);
    }
    socket.verify();
    log.finish(now());
}
}  // namespace

int main(int argc, char** argv) {
    try {
        run(sa::config(argc, argv, true));
    } catch (const std::exception& e) {
        std::cerr << "responder: " << e.what() << '\n';
        return 1;
    }
}
