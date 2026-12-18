#pragma once

#include "sa/exchange.hpp"
#include <string>
#include <vector>

namespace sa {
using Tick = std::uint64_t;
constexpr Tick second = 1'000'000'000;
constexpr Tick period = second / 10;
constexpr std::uint16_t service_port = 46000;
Tick now();

struct Config {
    std::string device;
    Peer local, remote;
    RunId run;
    std::string hex;
    Tick count;
};
Config config(int argc, char** argv, bool responder);

class Descriptor {
    int fd_;
public:
    explicit Descriptor(int fd);
    ~Descriptor();
    Descriptor(const Descriptor&) = delete;
    Descriptor& operator=(const Descriptor&) = delete;
    Descriptor(Descriptor&& other) noexcept;
    int get() const { return fd_; }
};

struct Packet {
    Datagram data{};
    Peer source{};
    Tick time{};
    std::size_t size{};
    int error{};
};

class Socket {
    Descriptor fd_, timer_;
    unsigned index_;
    std::string device_;
    Peer local_;
public:
    Socket(const Config& c, bool responder);
    void verify() const;
    int descriptor() const { return fd_.get(); }  // Borrowed for the separate path MTU workload.
    std::uint16_t port() const { return local_.port; }
    bool readable_until(Tick cutoff);
    Packet read();
    int send(const Datagram& data, const Peer* to, Tick& at);
};

struct Event {
    const char* kind;
    Tick time, seq, planned, wire;
    int error;
    bool reordered;
};

class Ledger {
    const Config& c_;
    const char* source_;
    std::vector<Event> events_;
public:
    Ledger(const Config& c, const char* source);
    void ready(std::uint16_t port) const;
    void add(const char* kind, Tick time, Tick seq = 0, Tick planned = 0,
             Tick wire = 0, int error = 0, bool reordered = false);
    void finish(Tick time);
};
}  // namespace sa
