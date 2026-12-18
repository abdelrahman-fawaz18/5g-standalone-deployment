# Transport failover

[Documentation index](../README.md) · Verification

The uninterrupted control delivered **900 of 900 replies** on the primary link. With that link down for 20 seconds, each scored trial delivered **898 of 900**. The original 5G session survived every change.

## All three scored link failures

At second 30, the site router disabled its end of the primary link (`p0`). Both routers detected loss of carrier and selected the backup (`p1`) without waiting for the 40-second OSPF dead timer.

<picture>
  <source media="(max-width: 660px)" srcset="../figures/link-trials-narrow.png">
  <img src="../figures/link-trials.png" alt="Upper bounds for carrier loss at both routers, backup selection at both routers and receipt of reply 303 at the device. All three trials delivered that reply within 208.804 ms.">
</picture>

Both routers had to select the backup and the device had to receive the first qualifying reply within five seconds. Each of the ten qualifying exchanges had to cross the backup **in both directions at both routers**.

| Interval in ms | A | B | C |
| --- | ---: | ---: | ---: |
| First backup reply | 205.366 | 208.804 | 204.817 |
| Tenth backup reply | 1,104.632 | 1,103.647 | 1,103.762 |
| Longest reply gap | 300.646 | 303.771 | 300.578 |
| First restored primary reply | 207.194 | 10,205.730 | 204.616 |

Backup times start at link loss. Primary return times start at restoration. Both are [upper bounds](method.md#recovery-timing). The gap measures actual spacing between replies.

## What the captures show in trial B

Only the device recorded requests 301 and 302. It sent 301 about 1 ms before the earliest possible shutdown. Neither request reached the first transit capture. The exact discard point remains unknown.

<picture>
  <source media="(max-width: 660px)" srcset="../figures/primary-link-loss-narrow.png">
  <img src="../figures/primary-link-loss.png" alt="In trial B, replies 300 and 303 arrived 303.771 ms apart. Reply 303 arrived within 208.804 ms of link loss and 9.836 ms after its own request.">
</picture>

[Request 303](../implementation/packet-analysis.md) started ten consecutive successful exchanges on the backup. Its [round trip](../implementation/probe.md) excludes the wait for the next successful send.

## Why the primary returned later in trial B

The site router restored the link at second 50. In B, neither router named its neighbor in its first OSPF Hello. The next pair named the peer. Database exchange began about 10 seconds after the first Hello, consistent with one [Hello interval](../architecture/transport.md).

<picture>
  <source media="(max-width: 660px)" srcset="../figures/return-to-primary-narrow.png">
  <img src="../figures/return-to-primary.png" alt="A and C returned to the primary at request 503. B stayed on the backup through request 602. All 100 additional exchanges succeeded.">
</picture>

Both directions carried traffic on the restored primary within the 30-second limit. Every request after 302 succeeded, including those sent during the return.

**Stable intervals.** All three trials delivered 200/200 before loss, 100/100 on the backup and 100/100 after return. The respective minimums were 198, 99 and 99.

[Link control](../../tools/transport_guard.py) · [Route and reply checks](../../tools/transport_incident.py) · [Trial comparison](../../tools/transport_series.py) · [Path tests](../../tests/integration/test_transport_protection.py) · [Series tests](../../tests/integration/test_transport_series.py)

## Source map

The link event sets the time origin. Forwarding samples show which route the routers selected, and matching captures establish which path carried the replies.

<picture>
  <source media="(max-width: 660px)" srcset="../figures/source-failover-narrow.svg">
  <img src="../figures/source-failover.svg" alt="In trial B the link guard changed p0. Both routers selected p1 within 134.050 ms. The analyzer combined the link clock, forwarding samples and packet records. Reply 303 started ten qualifying backup exchanges, with a recovery upper bound of 208.804 ms from link loss.">
</picture>

[Link controller](../../tools/transport_control.py) · [Link guard](../../tools/transport_guard.py) · [Forwarding samples](../../tools/transport_fib.py)

[Probe correlation](../../tools/probe_trace.py) · [Transit correlation](../../tools/transport_trace.py)

[Trial analysis](../../tools/transport_incident.py) · [Trial comparison](../../tools/transport_series.py)

[All source maps](../README.md#source-map)

---

[All guides](../README.md) · [N3 interruption →](n3-interruption.md)
