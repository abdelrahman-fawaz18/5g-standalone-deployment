# Routing and link protection

[Documentation index](../README.md) · Network architecture

The site router and core router have two point-to-point links. Both exchange routing messages while the primary carries subscriber traffic. Either link can carry the same base station addresses and tunnel endpoints.

<picture>
  <source media="(max-width: 660px)" srcset="../figures/routing-paths-narrow.png">
  <img src="../figures/routing-paths.png" alt="Router addresses and OSPF costs. The primary transit uses 10.65.0.0/30 at cost 10. The backup uses 10.65.0.4/30 at cost 100.">
</picture>

## Which routes change?

The [endpoint routes](../../tools/transport_plan.py) stay fixed. The base station sends signaling to the AMF and user traffic to the UPF through the site router at `10.64.0.1`. Both core functions reach the base station through the core router at `172.28.0.30`. Only the routers change the next hop between them.

| Router and destination | Primary p0 | Backup p1 |
| --- | --- | --- |
| Site → `172.28.0.0/24` | `10.65.0.2` | `10.65.0.6` |
| Core → `10.64.0.0/24` | `10.65.0.1` | `10.65.0.5` |

<details>
<summary>Interface addresses and subscriber networks</summary>

| Network | Endpoints in this deployment |
| --- | --- |
| Radio samples · `10.63.0.0/24` | Device .3 ↔ base station .2 |
| Site · `10.64.0.0/24` | Base station .2 ↔ site router .1 |
| Core · `172.28.0.0/24` | Router .30, AMF .12, SMF .18, UPF .19 |
| UE pool · `10.60.0.0/24` | UPF .1, observed UE .2. Check the assignment on each run. |
| Data network · `10.62.0.0/24` | UPF .2 ↔ echo server .10 |

</details>

## How a path becomes eligible

The [Open Shortest Path First configuration](../../tools/transport_ospf.py) puts both links in area 0. The router LANs are passive. Before traffic starts, [routing checks](../../tools/transport_routing.py) require both adjacencies to reach Full and verify the preferred route in the Linux forwarding table in both directions.

<picture>
  <source media="(max-width: 660px)" srcset="../figures/ospf-return-narrow.png">
  <img src="../figures/ospf-return.png" alt="Carrier loss moves traffic to p1. On restoration p0 needs two-way Hello recognition and routing database exchange before it carries the service again.">
</picture>

The experiment lowered a virtual interface. Both routers saw carrier loss directly. **The 40-second dead timer never had to expire.** In trial B, the first Hello packets after restoration omitted the peer. Database exchange began about one 10-second Hello interval later. The backup carried 100 additional exchanges during the wait.

## What the backup protects

A single link can fail while both routers remain available. A router failure or host failure affects both paths. A [block at the base station](../verification/n3-interruption.md) also affects both because it stops traffic before path selection.

[Compare the three outages](../verification/transport-failover.md) · [Forwarding observations](../../tools/transport_fib.py) · [OSPF tests](../../tests/integration/test_transport_ospf.py)

---

[All guides](../README.md) · [C++ probe and echo server →](../implementation/probe.md)
