# N3 interruption

[Documentation index](../README.md) · Verification

**Both routers kept the primary route while application replies stopped.** The base station blocked the user-data tunnel upstream of the site router. Neither available path could carry packets that never reached it.

<picture>
  <source media="(max-width: 660px)" srcset="../figures/n3-block-narrow.png">
  <img src="../figures/n3-block.png" alt="The base station blocked N3 traffic toward the user plane function. N2 signaling and both transport links stayed up.">
</picture>

## Both scored N3 interruptions

Each trial had its own uninterrupted control. In a fresh deployment, the base station applied a temporary rule to GTP-U traffic between the two N3 endpoints on UDP port 2152. The rule ran from second 30 to second 35.

| Observation | A | B |
| --- | ---: | ---: |
| Control replies | 900/900 | 900/900 |
| Interruption replies | 849/900 | 851/900 |
| Unanswered requests | 301–351 | 302–350 |
| Longest reply gap (ms) | 5,196.991 | 5,002.048 |

The device recorded all 100 unanswered sends. To isolate requests made while the rule was definitely active, the analysis excluded an extra half second at each end of the confirmed interval.

<picture>
  <source media="(max-width: 660px)" srcset="../figures/denial-trials-narrow.png">
  <img src="../figures/denial-trials.png" alt="Requests 307–346 in A and 307–345 in B fell inside the guarded interval. None of these 79 requests reached the server.">
</picture>

Neither transit link, the user plane function nor the server recorded those 79 requests. The outbound drop counter increased in both trials.

The rule covered both directions, but the server could only echo requests it received. These observations establish **uplink blocking**. Testing downlink blocking independently would require a separate sender.

## Why recovery starts with request 352

In B, request 351 succeeded. Its send timestamp fell inside the interval when the rule was being removed. The reply counts toward delivery, but the send was too early to establish recovery.

<picture>
  <source media="(max-width: 660px)" srcset="../figures/n3-recovery-narrow.png">
  <img src="../figures/n3-recovery.png" alt="Request 351 succeeded only in B. Requests 352 through 361 formed the first ten consecutive timely exchanges after confirmed rule removal in both trials.">
</picture>

| Upper bound from removal | A | B |
| --- | ---: | ---: |
| Reply 352 (ms) | 104.305 | 105.270 |
| Confirmation at reply 361 (ms) | 1,005.265 | 1,004.856 |

The [recovery clock](method.md#recovery-timing) excludes the five-second block. Both trials met the five-second recovery limit on the **original primary route**, with the same signaling association, data session and tunnel identifiers.

**Stable intervals.** Both trials delivered 200/200 before the block and 450/450 after recovery. The respective minimums were 198 and 446.

[Base station rule](../../tools/n3_guard.py) · [Continuity and recovery checks](../../tools/n3_trace.py) · [Boundary tests](../../tests/integration/test_n3.py) · [Compare link loss](transport-failover.md)

## Source map

Read the three rows together. The block stopped uplink delivery while the original session and primary route remained in place. Recovery timing begins at rule removal.

<picture>
  <source media="(max-width: 660px)" srcset="../figures/source-n3-narrow.svg">
  <img src="../figures/source-n3.svg" alt="n3_control.py authorizes the interruption and n3_guard.py blocks GTP-U at the base station from 30 to 35 seconds. The original signaling association, PDU session, tunnel identifiers and primary route persist. Both trials count reply 352 as the first recovery reply after rule removal.">
</picture>

[N3 controller](../../tools/n3_control.py) · [Block and removal](../../tools/n3_guard.py)

[Session evidence](../../tools/n3_trace.py) · [Primary path evidence](../../tools/transport_trace.py)

[All source maps](../README.md#source-map)

---

[All guides](../README.md) · [Uplink performance →](uplink-results.md)
