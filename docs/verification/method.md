# Measurement method and scope

[Documentation index](../README.md) · Verification

The device kept its data session through all five scored faults. Link loss moved the service onto the backup. The N3 block stopped delivery at the base station, before either route could carry the packet.

<picture>
  <source media="(max-width: 660px)" srcset="../figures/exchange-history-narrow.png">
  <img src="../figures/exchange-history.png" alt="In the 900 scheduled requests per trial, the N3 interruptions left 51 and 49 requests unanswered. Link failures missed two each. The backup carried 200, 300 and 200 exchanges respectively.">
</picture>

## Controls and session continuity

Each deployment used one software device, a simulated radio link and a fresh subscriber on a single host. The [probe](../implementation/probe.md) sent 900 numbered 128-byte UDP requests at 100 ms intervals. Only the first exact reply from the expected peer within two seconds counted as timely.

<picture>
  <source media="(max-width: 660px)" srcset="../figures/trial-scope-narrow.png">
  <img src="../figures/trial-scope.png" alt="Ten fresh deployments included two N3 controls, one link control, two unscored pilots and five scored faults.">
</picture>

| Check | Observation |
| --- | --- |
| Controls | All three delivered 900/900 on the primary route. Each required at least 891 timely replies. |
| Send schedule | All 9,000 sends met the schedule. A valid run required at least 891 on-time sends and no gap over 250 ms. |
| Session | N2 signaling identifiers, the core forwarding session and the tunnel identifiers stayed consistent through each fault. |
| Captures | All 80 capture logs reported zero kernel drops. Each control matched 9,000 [packet observations](../implementation/packet-analysis.md), five per direction per exchange. |

## Recovery timing

The fault guards recorded timestamps on either side of each change. Only a request timestamped **after the latest possible change** can start recovery. The link analysis uses the pre-encoding timestamp. The N3 analysis uses the socket send time. Both measure elapsed time from **the earliest possible change**, giving a conservative upper bound.

<picture>
  <source media="(max-width: 660px)" srcset="../figures/recovery-clocks-narrow.png">
  <img src="../figures/recovery-clocks.png" alt="The elapsed time starts at link loss or removal of the N3 block. The first eligible reply starts a sequence of ten timely replies. The last arrival confirms recovery.">
</picture>

Recovery requires **ten consecutive requests with timely replies**. The reply to the first request sets the recovery bound. The last arrival confirms the sequence. The results round each upper bound up to the nearest microsecond.

The device measures round-trip time separately on its monotonic clock. Captures establish path and direction. The analysis makes no one-way delay estimate.

## Which experiments count

| Experiment | Measured revision | Sample |
| --- | --- | --- |
| [Link loss](transport-failover.md) and [N3 interruption](n3-interruption.md) | `a2c7b36985a6` | Five faults without background load |
| [Uplink](uplink-results.md) | `673a8004a024` | Eight scored runs with healthy links |
| [Packet sizes](packet-size.md) | `1af682a702d2` | 33 attempts per direction on the primary |

Pilots and earlier fault series stay outside the scored comparisons. These experiments leave physical radio, independent sites, multiple subscribers and failover under load untested.

<details>
<summary>How the records were separated</summary>

The uplink series preceded the final link and N3 trials. The later review changed how the software investigated swap counters. The packet matching, workload and scoring rules stayed fixed. The original load revision remains attached to those measurements.

The earlier direct-access control used a different topology. The earlier routed fault series also ran on a different build. Neither contributes to the five fault trials above. The separate size sweep used independent senders in both directions.

The three controls, five faults and two pilots together produced 8,842 complete exchanges and 158 unanswered sends observed only at the device. That accounts for **88,578 matched positions** across ten deployments. Those totals include intentional losses and cannot estimate service availability.

</details>

## Build and replay evidence

An [independent build](../operations/build-and-test.md) reproduced all three C++ executables byte for byte. Offline replay checked the ten routed deployments and nine uplink records, including rehearsals. Replay requires the original captures and records.

[Series checks](../../tools/transport_series.py) · [Continuity checks](../../tools/n3_trace.py) · [Replay](../../tools/release_review.py) · [Evidence tests](../../tests/integration/test_release_review.py)

---

[All guides](../README.md) · [Transport failover →](transport-failover.md)
