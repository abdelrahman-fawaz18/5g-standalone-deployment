# Engineering decisions

[Documentation index](README.md) · Decisions and sources

During the N3 interruption, the device stayed registered while the server stopped seeing requests. That outcome separates three questions that a successful registration alone cannot answer.

<picture>
  <source media="(max-width: 660px)" srcset="figures/design-tradeoffs-narrow.png">
  <img src="figures/design-tradeoffs.png" alt="Session continuity comes from N2 and N4 signaling. Captures at both ends of both links identify the route. An exact echo and the device clock establish application recovery.">
</picture>

## Isolate the failure

| Choice | Engineering consequence |
| --- | --- |
| [One host and a local core](architecture/routed-service.md) | Fresh Compose networks and volumes isolate each subscriber. The radio, routers and core still share compute, power and the kernel. |
| [Digital radio link](../tools/rfsim_config.py) | Matching software endpoints expose both sides of access setup. The measurements exclude over-the-air propagation and hardware timing. |
| [Unequal OSPF costs](../tools/transport_ospf.py) | Costs 10 and 100 establish a predictable primary route. Equal costs could distribute flows across both links before the fault. |
| [Scoped fault guards](implementation/controller.md) | An independent guard can undo a change if the controller exits. Emergency restoration disqualifies the scheduled timing result. |

## Distinguish routing from delivery

The [N3 rule](../tools/n3_control.py) interrupts the data tunnel at the base station while leaving both routes available. Stopping the forwarding function in the core would also disturb session control. Taking down the primary link instead tests whether routing can protect an intact tunnel.

<picture>
  <source media="(max-width: 660px)" srcset="figures/fault-comparison-narrow.png">
  <img src="figures/fault-comparison.png" alt="Blocking N3 stopped data before either router. Losing the primary transit link left an alternate route for the same session.">
</picture>

The [probe controller](../tools/reference_probe.py) starts the sender and responder. The [C++ sender](implementation/probe.md) accepts an echo only when the source and every byte match. [Python analysis](implementation/packet-analysis.md) then identifies the path independently in each direction.

In [failover trial B](verification/transport-failover.md), both routers selected the backup within **134.050 ms**. The first qualifying reply arrived within **208.804 ms**. Both bounds start at link loss. Only the second includes the wait for a successful probe.

## Where the design stops

Silent peer loss would require a separate detection experiment. Independent-site resilience would require separate failure domains. The [uplink measurements](verification/uplink-results.md) used healthy links throughout, so recovery under load remains unmeasured.

---

[All guides](README.md) · [Sources and attribution →](sources.md)
