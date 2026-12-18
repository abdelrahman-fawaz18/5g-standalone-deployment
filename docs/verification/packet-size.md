# N3 fragmentation

[Documentation index](../README.md) · Verification

An inner IPv4 packet of **1,456 bytes** crossed the primary path in a single outer packet. Adding one byte produced **two outer IPv4 fragments**. The receiver still recovered the entire datagram in both directions.

## Why one extra byte produced a 21-byte fragment

On this [N3 tunnel](../implementation/packet-analysis.md), the outer IPv4 header added 20 bytes, UDP added 8 and GTP-U added 16. The 1,500-byte link therefore carried 1,456 inner bytes before fragmentation, including the inner IP and UDP headers. That left **1,428 bytes for application data**.

<picture>
  <source media="(max-width: 660px)" srcset="../figures/fragmentation-narrow.png">
  <img src="../figures/fragmentation.png" alt="With 44 extra bytes, a 1,456-byte inner packet fits. A 1,457-byte inner packet produces a 1,500-byte first fragment and a 21-byte second fragment with its own 20-byte IPv4 header.">
</picture>

The sender set **Don't Fragment** on the inner packet. The outer header permitted fragmentation. The first fragment carried 1,480 payload bytes. The next started at offset 1,480 with the same IPv4 identification and one remaining byte. Each fragment had its own IPv4 header.

## Independent sends in both directions

The device and server each sent three repetitions of the same size sequence on the primary route. Small 156-byte markers opened and closed every repetition. These were independent transmissions, separate from the [echo trials](method.md).

<picture>
  <source media="(max-width: 660px)" srcset="../figures/size-sweep-narrow.png">
  <img src="../figures/size-sweep.png" alt="In each direction, 21 packets crossed intact and nine crossed as pairs of outer fragments. The sender rejected three 1,501-byte attempts locally.">
</picture>

<details>
<summary>All ten tested sizes and delivery counts</summary>

| Inner IPv4 bytes | Outer IPv4 bytes | Uplink | Downlink |
| ---: | ---: | ---: | ---: |
| 156 | 200 | 6/6 | 6/6 |
| 1,399 | 1,443 | 3/3 | 3/3 |
| 1,400 | 1,444 | 3/3 | 3/3 |
| 1,401 | 1,445 | 3/3 | 3/3 |
| 1,455 | 1,499 | 3/3 | 3/3 |
| **1,456** | **1,500** | 3/3 | 3/3 |
| **1,457** | **1,500 + 21** | 3/3 | 3/3 |
| 1,499 | 1,500 + 63 | 3/3 | 3/3 |
| 1,500 | 1,500 + 64 | 3/3 | 3/3 |
| 1,501 | Local rejection | 0/3 | 0/3 |

</details>

At 1,501 bytes, the kernel returned `EMSGSIZE` before transmission. Across both directions, the other 60 datagrams arrived intact. Each of the three N3 capture sites recorded 42 whole packets and 36 fragments.

## Why the configured value differed

The session manager specified a maximum transmission unit (MTU) of 1,400 bytes. The session request and acceptance carried no IPv4 MTU value. The device tunnel reported 1,500 bytes.

This boundary applies to the measured header layout and primary path. The backup path and IPv6 were outside the sweep.

[Size generator](../../src/probe/mtu.cpp) · [Fragment and payload checks](../../tools/transport_mtu.py) · [Boundary tests](../../tests/integration/test_transport_mtu.py)

---

[All guides](../README.md) · [Build and test →](../operations/build-and-test.md)
