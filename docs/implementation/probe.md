# C++ probe and echo server

[Documentation index](../README.md) · Software implementation

The device schedules 900 numbered UDP requests 100 ms apart. Each request has its own record, so a duplicate reply cannot fill a gap left by another request.

<picture>
  <source media="(max-width: 660px)" srcset="../figures/probe-payload-narrow.png">
  <img src="../figures/probe-payload.png" alt="A 128-byte UDP payload contains a 48-byte header and 80 bytes of test data. A 16-byte run ID distinguishes request 303 in this deployment from the same sequence number in another.">
</picture>

## What crosses the network

The [encoder](../../src/probe/wire.cpp) writes multibyte integers in network byte order. For request 303, the eight sequence bytes end in `01 2F`. The [Python analyzer](packet-analysis.md) can reconstruct the entire payload from the run ID, sequence number and encoded timestamp.

<details>
<summary>Byte offsets and checksum coverage</summary>

| Byte offsets | Contents |
| --- | --- |
| 0–7 | `5GSA`, version 1, message type 1, two reserved zero bytes |
| 8–23 | Run ID |
| 24–31 | Sequence number, starting at 1 |
| 32–39 | Timestamp in nanoseconds, taken before encoding |
| 40–43 | Body length of 80 bytes and two reserved zero bytes |
| 44–47 | CRC-32 over all 128 bytes with the checksum field zeroed |
| 48–127 | Test data. Each byte equals the sequence plus its zero-based body offset, modulo 256. |

</details>

## How a reply counts

The [echo server](../../src/probe/echo.cpp) checks the sender’s IP address and port, run ID, sequence range, message format and expiration time. It echoes the bytes unchanged within its rate limit.

The [sender](../../src/probe/sender.cpp) looks up the original request. [`match_echo()`](../../src/probe/wire.cpp) checks the source, validates the message and compares every byte. [`receive()`](../../src/probe/exchange.cpp) records only the first valid reply time.

<picture>
  <source media="(max-width: 660px)" srcset="../figures/receipt-checks-narrow.png">
  <img src="../figures/receipt-checks.png" alt="Synthetic receipt tests. A first valid reply at exactly two seconds is timely. Another copy one nanosecond later is a duplicate. A separate request whose first reply arrives one nanosecond past the deadline is late.">
</picture>

## Where the round trip starts

<picture>
  <source media="(max-width: 660px)" srcset="../figures/probe-clock-narrow.png">
  <img src="../figures/probe-clock.png" alt="In link trial B, request 303 took 9.836 ms from just before sendto to just after recvmsg. The encoded timestamp came before packet preparation.">
</picture>

The [socket code](../../src/probe/socket.cpp) reads the device’s monotonic clock just before sending and immediately after receiving. Request 303 took **9.836 ms** in link trial B. This excludes encoding time and avoids dependence on the server clock. The [failover interval](../verification/transport-failover.md) begins earlier, at link loss.

The sender logs skipped time slots and send errors separately. The analyzer counts a missing reply only for a successful send with no valid reply by the end of the five-second drain window.

[Receipt boundary tests](../../tests/codec/exchange_check.cpp) · [Independent Python codec check](../../tests/codec/oracle.py)

## Source map

The device timestamps both ends of the exchange on one clock. Encoding happens before the measured interval, and reply classification happens afterward.

<picture>
  <source media="(max-width: 660px)" srcset="../figures/source-probe-narrow.svg">
  <img src="../figures/source-probe.svg" alt="The UE encodes the payload before the timer starts. socket.cpp samples the same UE clock just before sendto and just after recvmsg. echo.cpp returns the same 128 bytes. wire.cpp and exchange.cpp validate and classify the reply. Trial B RTT was 9.836 ms.">
</picture>

[Sender](../../src/probe/sender.cpp) · [Wire format](../../src/probe/wire.cpp) · [Socket timing](../../src/probe/socket.cpp)

[Echo server](../../src/probe/echo.cpp) · [Reply handling](../../src/probe/exchange.cpp) · [Probe correlation](../../tools/probe_trace.py)

[All source maps](../README.md#source-map)

---

[All guides](../README.md) · [Python deployment controller →](controller.md)
