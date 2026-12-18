# 5G Standalone technical documentation

Follow one device through the radio access network, the routed backhaul and the mobile core. Then inspect how the deployment verifies delivery when a link fails or the user-data tunnel is blocked.

<picture>
  <source media="(max-width: 540px)" srcset="figures/network-narrow.png">
  <img src="figures/network.png" alt="A simulated radio link connects the device and base station. The two routers offer primary and backup paths into the 5G core and private data network.">
</picture>

## Follow request 303

In [failover trial B](verification/transport-failover.md#what-the-captures-show-in-trial-b), the first successful exchange after link loss took the backup path. [Five captures](implementation/packet-analysis.md#ten-observations-of-one-exchange) show where the packet went. The [probe timestamps](implementation/probe.md#where-the-round-trip-starts) explain why the **9.836 ms** round trip differs from the **208.804 ms** recovery bound.

## Technical guides

| Subject | Guides |
| --- | --- |
| Network architecture | [Routed 5G service](architecture/routed-service.md) · [Routing and link protection](architecture/transport.md) |
| Software implementation | [C++ probe and echo server](implementation/probe.md) · [Python deployment controller](implementation/controller.md) · [Packet correlation](implementation/packet-analysis.md) |
| Verification | [Measurement method and scope](verification/method.md) · [Transport failover](verification/transport-failover.md) · [N3 interruption](verification/n3-interruption.md) · [Uplink performance](verification/uplink-results.md) · [N3 fragmentation](verification/packet-size.md) |
| Operations | [Build and test](operations/build-and-test.md) · [Deploy and recover](operations/routed-service.md) |
| Decisions and sources | [Engineering decisions](decisions.md) · [Sources and attribution](sources.md) |

## Source map

Start with the network behavior you want to understand. Each map connects a part of the deployment to its implementation and the evidence it produces.

| Area | Engineering question | Start in the source |
| --- | --- | --- |
| [Deployment controller](implementation/controller.md#source-map) | Which resources belong to this deployment? | [`reference_pilot.py`](../tools/reference_pilot.py) |
| [Radio access](architecture/routed-service.md#source-map) | How does the simulated device join the network? | [`rfsim_config.py`](../tools/rfsim_config.py) |
| [C++ probe](implementation/probe.md#source-map) | Where does the round trip start and end? | [`sender.cpp`](../src/probe/sender.cpp) |
| [Transport failover](verification/transport-failover.md#source-map) | When did traffic move to the backup path? | [`transport_control.py`](../tools/transport_control.py) |
| [N3 interruption](verification/n3-interruption.md#source-map) | Did the session survive the N3 interruption? | [`n3_control.py`](../tools/n3_control.py) |
| [Uplink performance](verification/uplink-results.md#source-map) | How did background load affect the service probes? | [`load_profile.py`](../tools/load_profile.py) |

[Project overview](../README.md)
