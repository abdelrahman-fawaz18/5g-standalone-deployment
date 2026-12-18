# Packet correlation

[Documentation index](../README.md) · Software implementation

In [failover trial B](../verification/transport-failover.md), request 303 crossed the backup link and the echo returned over that same link. The evidence comes from five separate captures along the route.

<picture>
  <source media="(max-width: 660px)" srcset="../figures/request-303-narrow.png">
  <img src="../figures/request-303.png" alt="Request 303 travels from the device through the base station, both ends of the backup link and the user plane function to the echo server. Its reply returns over the same link.">
</picture>

## Ten observations of one exchange

Read the request column down and the reply column up. Each capture numbers its own frames. Frame 39 at the site router and frame 39 at the core router are separate observations.

| Capture location | Request frame ↓ | Reply frame ↑ |
| --- | ---: | ---: |
| Device tunnel | 603 | 604 |
| Site router, backup link | 39 | 40 |
| Core router, backup link | 39 | 40 |
| User plane function, N3 | 639 | 640 |
| Echo server, N6 | 601 | 602 |

Device frames 601 and 602 carry requests 301 and 302. Neither request appeared at either router, the user plane function or the server. This narrows the loss to the segment before the first transit capture. The exact discard point remains unknown.

## How the analyzer joins the captures

The inner packet keeps its addresses across the tunnel. Between the base station and the user plane function, the transport network forwards the outer packet.

<picture>
  <source media="(max-width: 660px)" srcset="../figures/n3-packet-narrow.png">
  <img src="../figures/n3-packet.png" alt="The original 128-byte payload stays inside the UE datagram. On N3 the base station adds outer IP, UDP and GTP-U headers. The UPF removes them for N6 delivery.">
</picture>

The [packet-size sweep](../verification/packet-size.md) measured how those headers changed the largest unfragmented packet.

<picture>
  <source media="(max-width: 660px)" srcset="../figures/correlation-keys-narrow.png">
  <img src="../figures/correlation-keys.png" alt="The analyzer rebuilds the payload from the sender log, checks the inner endpoints and directional tunnel identifier, then matches the sequence and direction to a link at each router.">
</picture>

| Evidence | Verification |
| --- | --- |
| Sender log | [`payload()`](../../tools/probe_trace.py) rebuilds all 128 bytes from the run ID, sequence and encoded timestamp. |
| Session setup | [`session()`](../../tools/reference_trace.py) matches uplink and downlink tunnel identifiers across N2 access signaling and N4 forwarding instructions. |
| Captured packet | [`packet()`](../../tools/probe_trace.py) checks the inner IP addresses, UDP ports, 136-byte UDP length and payload. On N3 it also checks the outer endpoints, destination port 2152 and directional tunnel identifier. |
| Router observations | [`check_index()`](../../tools/transport_trace.py) indexes frames by sequence and direction. [`traffic()`](../../tools/transport_incident.py) checks that both routers agree on the link for each direction. |

## A synthetic test of the return path

The recovery [scorer](../../tools/transport_incident.py) requires ten consecutive timely exchanges on the expected link in both directions at both routers.

The [scoring test](../../tests/integration/test_transport_protection.py) changes only the core router’s return link for sequence 302. That exchange no longer qualifies, so the first sequence in the streak moves to 303.

Separate [packet tests](../../tests/integration/test_probe_trace.py) reject a stale run ID, a changed payload or an incorrect tunnel identifier.

---

[All guides](../README.md) · [Measurement method and scope →](../verification/method.md)
