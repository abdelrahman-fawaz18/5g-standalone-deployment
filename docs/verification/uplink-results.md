# Uplink performance

[Documentation index](../README.md) · Verification

In four separate **1 Mbit/s** trials, the server received all 7,500 background datagrams per measured minute. The device received all 600 probe replies on time in each minute.

## Uplink method

A paced UDP stream and a [128-byte echo probe](../implementation/probe.md) shared one 5G session. The simulated radio used 106 physical resource blocks and fixed CPU assignments. Both transport links stayed healthy. The primary carried the traffic.

<picture>
  <source media="(max-width: 660px)" srcset="../figures/uplink-measurement-narrow.png">
  <img src="../figures/uplink-measurement.png" alt="The background stream and echo probe share the same device and primary route. The comparison window runs from second 15 up to second 75 of each 90-second deployment.">
</picture>

The analysis selected datagrams by send time and counted the first arrival of each through second 80. Five capture points verified the same packet identities and payloads. Each datagram counted once.

| Check | Required for a pass |
| --- | --- |
| Offered load | Within 5% of the target rate |
| Background delivery | At least 99% of distinct sends |
| Probe delivery | At least 594/600 timely replies and no two consecutive seconds without a reply during the run |

<picture>
  <source media="(max-width: 660px)" srcset="../figures/uplink-delivery-narrow.png">
  <img src="../figures/uplink-delivery.png" alt="The server received 1,875 datagrams at 0.25 Mbit/s, 3,750 at 0.5 Mbit/s and 7,500 in each of four 1 Mbit/s runs. All 35,625 arrived.">
</picture>

Each 1,000-byte UDP payload includes the benchmark header. At the highest rate, 7,500 × 1,000 bytes × 8 bits/byte ÷ 60 seconds gives **1 Mbit/s**. This excludes probe traffic and tunnel overhead.

## Measurements by run

Runs 1 and 8 used only the probe. Run 4 introduced the 1 Mbit/s load. Runs 5–7 repeated it (A–C). Across the eight scored minutes, **4,800 of 4,800** exact replies met the two-second deadline. The rehearsal is excluded.

<picture>
  <source media="(max-width: 660px)" srcset="../figures/uplink-latency-narrow.png">
  <img src="../figures/uplink-latency.png" alt="Probe round-trip p95 ranged from 7.662 to 8.370 ms in the four 1 Mbit/s trials. Opening and closing controls measured 8.374 and 8.809 ms.">
</picture>

<details>
<summary>Packet counts and both latency windows for all eight runs</summary>

| Run | Mbit/s | Delivered / sent | 60 s p95 (ms) | 90 s p95 (ms) |
| --- | ---: | ---: | ---: | ---: |
| 1 | 0 | — | 8.374 | 8.383 |
| 2 | 0.25 | 1,875/1,875 | 8.298 | 8.344 |
| 3 | 0.5 | 3,750/3,750 | 8.040 | 8.121 |
| 4 | 1 | 7,500/7,500 | 7.759 | 7.954 |
| 5 | 1 | 7,500/7,500 | 7.662 | 7.960 |
| 6 | 1 | 7,500/7,500 | 8.370 | 8.371 |
| 7 | 1 | 7,500/7,500 | 7.701 | 7.814 |
| 8 | 0 | — | 8.809 | 8.697 |

The packet counts cover the central minute. The 95th percentile (p95) is the 570th of 600 sorted round-trip times for that minute, or the 855th of 900 for the full run.

</details>

The four 1 Mbit/s runs varied by 0.708 ms, more than the 0.258 ms difference between the two lower rates. One run at each lower rate cannot establish a latency trend.

The series measured operation through 1 Mbit/s. Maximum capacity and [failover](transport-failover.md) under load remain unmeasured.

[Traffic profile](../../tools/load_profile.py) · [Series rules](../../tools/load_series.py) · [Datagram accounting](../../tools/load_trace.py) · [Latency calculation](../../tools/load_review.py) · [Measurement tests](../../tests/integration/test_load.py)

## Source map

The load and probe streams ran concurrently. Each count covers one measured minute. The latency range spans the four per-run 95th percentiles at 1 Mbit/s.

<picture>
  <source media="(max-width: 660px)" srcset="../figures/source-uplink-narrow.svg">
  <img src="../figures/source-uplink.svg" alt="One-way UDP load and round-trip echo probes traverse the same session on the primary path. The four 1 Mbit/s runs each delivered 7,500 of 7,500 background datagrams and 600 of 600 probes on time in the central minute. load_review.py compares delivery with probe RTT.">
</picture>

[Run selection](../../tools/load_series.py) · [Traffic profile](../../tools/load_profile.py) · [Traffic generation](../../tools/load_runtime.py)

[Sender](../../src/probe/sender.cpp) · [Echo server](../../src/probe/echo.cpp) · [Probe correlation](../../tools/probe_trace.py)

[Load packet counts](../../tools/load_trace.py) · [Performance analysis](../../tools/load_review.py)

[All source maps](../README.md#source-map)

---

[All guides](../README.md) · [N3 fragmentation →](packet-size.md)
