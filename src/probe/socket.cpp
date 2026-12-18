#include "sa/socket.hpp"

#include <arpa/inet.h>
#include <charconv>
#include <cstring>
#include <ifaddrs.h>
#include <iostream>
#include <memory>
#include <net/if.h>
#include <poll.h>
#include <stdexcept>
#include <string_view>
#include <sys/timerfd.h>
#include <system_error>
#include <unistd.h>
#include <utility>

namespace sa {
namespace {
void check(int result, const char* operation) {
    if (result < 0) throw std::system_error(errno, std::generic_category(), operation);
}

unsigned number(std::string_view s, unsigned limit, int base = 10) {
    unsigned value{};
    auto end = s.data() + s.size();
    auto result = std::from_chars(s.data(), end, value, base);
    if (result.ec != std::errc{} || result.ptr != end || value > limit)
        throw std::invalid_argument("numeric argument");
    return value;
}

Peer parse(const char* text, std::uint16_t port) {
    Peer peer{{}, port};
    if (inet_pton(AF_INET, text, peer.ipv4.data()) != 1) throw std::invalid_argument("IPv4");
    return peer;
}

sockaddr_in address(Peer peer) {
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(peer.port);
    std::memcpy(&addr.sin_addr, peer.ipv4.data(), 4);
    return addr;
}
}  // namespace

Config config(int argc, char** argv, bool server) {
    if (argc != 7) throw std::invalid_argument("device local-ip remote-ip remote-port run-id count");
    const auto port = static_cast<std::uint16_t>(number(argv[4], 65535));
    Config c{argv[1], parse(argv[2], server ? service_port : 0), parse(argv[3], port),
             {}, argv[5], number(argv[6], 900)};
    if (c.hex.size() != 32 || c.hex.find_first_not_of("0123456789abcdef") != std::string::npos ||
        !port || (!server && port != service_port) || !c.count || c.device.size() >= IFNAMSIZ)
        throw std::invalid_argument("profile");
    for (std::size_t i = 0; i < c.run.size(); ++i)
        c.run[i] = static_cast<std::uint8_t>(number(std::string_view(c.hex).substr(i * 2, 2), 255, 16));
    const auto ue = (server ? c.remote : c.local).ipv4;
    const auto n6 = (server ? c.local : c.remote).ipv4;
    const bool test = c.device == "lo" && ue == parse("127.0.0.1", 0).ipv4 && ue == n6;
    const bool lab = ue[0] == 10 && ue[1] == 60 && ue[2] == 0 && ue[3] > 1 && ue[3] < 255 &&
        n6 == parse("10.62.0.10", 0).ipv4 &&
        (server ? c.device.rfind("eth", 0) == 0 : (c.device == "uesimtun0" || c.device == "oaitun_ue1"));
    if (c.run == RunId{} || (!test && !lab)) throw std::invalid_argument("outside lab");
    return c;
}

Tick now() {
    timespec ts{};
    check(clock_gettime(CLOCK_MONOTONIC, &ts), "clock");
    return static_cast<Tick>(ts.tv_sec) * second + static_cast<Tick>(ts.tv_nsec);
}

Descriptor::Descriptor(int fd) : fd_(fd) { check(fd, "open descriptor"); }
Descriptor::~Descriptor() { if (fd_ >= 0) ::close(fd_); }
Descriptor::Descriptor(Descriptor&& other) noexcept : fd_(std::exchange(other.fd_, -1)) {}

Socket::Socket(const Config& c, bool responder)
    : fd_(::socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0)),
      timer_(timerfd_create(CLOCK_MONOTONIC, TFD_NONBLOCK | TFD_CLOEXEC)),
      index_(if_nametoindex(c.device.c_str())), device_(c.device), local_(c.local) {
    verify();
    check(setsockopt(fd_.get(), SOL_SOCKET, SO_BINDTODEVICE, device_.c_str(),
                     static_cast<socklen_t>(device_.size()+1)), "bind device");
    auto addr = address(local_);
    check(bind(fd_.get(), reinterpret_cast<sockaddr*>(&addr), sizeof(addr)), "bind address");
    if (!responder) {
        auto remote = address(c.remote);
        check(connect(fd_.get(), reinterpret_cast<sockaddr*>(&remote), sizeof(remote)), "connect");
    }
    socklen_t len = sizeof(addr);
    check(getsockname(fd_.get(), reinterpret_cast<sockaddr*>(&addr), &len), "bound tuple");
    local_.port = ntohs(addr.sin_port);
    if (!local_.port || addr.sin_addr.s_addr != address(local_).sin_addr.s_addr)
        throw std::runtime_error("incorrect local tuple");
}

void Socket::verify() const {
    if (!index_ || if_nametoindex(device_.c_str()) != index_) throw std::runtime_error("device changed");
    ifaddrs* first = nullptr;
    check(getifaddrs(&first), "interface addresses");
    std::unique_ptr<ifaddrs, decltype(&freeifaddrs)> guard(first, freeifaddrs);
    for (auto* i = first; i; i = i->ifa_next) {
        if (i->ifa_addr && i->ifa_addr->sa_family == AF_INET && device_ == i->ifa_name &&
            (i->ifa_flags & IFF_UP) && reinterpret_cast<sockaddr_in*>(i->ifa_addr)->sin_addr.s_addr ==
            address(local_).sin_addr.s_addr) return;
    }
    throw std::runtime_error("local IPv4 disappeared");
}

bool Socket::readable_until(Tick cutoff) {
    itimerspec timer{};
    timer.it_value = {static_cast<time_t>(cutoff / second), static_cast<long>(cutoff % second)};
    check(timerfd_settime(timer_.get(), TFD_TIMER_ABSTIME, &timer, nullptr), "absolute timer");
    pollfd fds[] = {{fd_.get(), POLLIN, 0}, {timer_.get(), POLLIN, 0}};
    int result;
    do { result = poll(fds, 2, -1); } while (result < 0 && errno == EINTR);
    check(result, "poll");
    if ((fds[0].revents | fds[1].revents) & (POLLNVAL | POLLHUP)) throw std::runtime_error("poll fd");
    return !fds[1].revents && (fds[0].revents & (POLLIN | POLLERR));
}

Packet Socket::read() {
    Packet p;
    sockaddr_in from{};
    iovec iov{p.data.data(), p.data.size()};
    msghdr msg{};
    msg.msg_name = &from;
    msg.msg_namelen = sizeof(from);
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    const auto n = recvmsg(fd_.get(), &msg, MSG_TRUNC);
    const int error = n < 0 ? errno : 0;
    p.time = now();
    if (error) { p.error = error; return p; }
    p.size = static_cast<std::size_t>(n);
    if ((msg.msg_flags & MSG_TRUNC) && p.size <= p.data.size()) p.size = p.data.size() + 1;
    std::memcpy(p.source.ipv4.data(), &from.sin_addr, 4);
    p.source.port = ntohs(from.sin_port);
    return p;
}

int Socket::send(const Datagram& data, const Peer* to, Tick& at) {
    auto addr = address(to ? *to : Peer{});
    at = now();
    const auto n = sendto(fd_.get(), data.data(), data.size(), MSG_NOSIGNAL,
                          to ? reinterpret_cast<sockaddr*>(&addr) : nullptr, to ? sizeof(addr) : 0);
    return n < 0 ? errno : (static_cast<std::size_t>(n) == data.size() ? 0 : EIO);
}

Ledger::Ledger(const Config& c, const char* source) : c_(c), source_(source) {
    events_.reserve(8192);
}
void Ledger::ready(std::uint16_t port) const {
    std::cout << "{\"ready\":" << port << ",\"run_id\":\"" << c_.hex << "\"}" << std::endl;
}
void Ledger::add(const char* kind, Tick time, Tick seq, Tick planned, Tick wire, int error, bool reordered) {
    if (events_.size() >= 8192) throw std::runtime_error("event budget exhausted");
    events_.push_back({kind, time, seq, planned, wire, error, reordered});
}
void Ledger::finish(Tick time) {
    add("complete", time);
    unsigned i = 0;
    for (const auto& e : events_) {
        std::cout << "{\"schema_version\":\"1.0\",\"record_type\":\"probe\",\"source\":\""
                  << source_ << "\",\"run_id\":\"" << c_.hex << "\",\"clock_domain\":\"monotonic\""
                  << ",\"event_index\":\"" << ++i << "\",\"event_type\":\"" << e.kind
                  << "\",\"time_ns\":\"" << e.time << "\",\"seq\":\"" << e.seq
                  << "\",\"planned_ns\":\"" << e.planned << "\",\"wire_ns\":\"" << e.wire
                  << "\",\"errno\":" << e.error << ",\"reordered\":" << (e.reordered ? "true" : "false")
                  << "}\n";
    }
    if (!std::cout.flush()) throw std::runtime_error("ledger write");
}
}  // namespace sa
