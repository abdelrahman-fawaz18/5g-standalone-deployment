# Deploy and recover

[Documentation index](../README.md) · Operations

> This guide describes the original Ubuntu deployment. This presentation copy omits seven versioned procedure files and the private run records. A live deployment requires the original procedure set and a prepared host.

Run one deployment at a time on a prepared Ubuntu host. Each gets a fresh synthetic subscriber, empty volumes and an exclusive lease identifying its resources.

<picture>
  <source media="(max-width: 660px)" srcset="../figures/run-lifecycle-narrow.png">
  <img src="../figures/run-lifecycle.png" alt="Verify the inputs and rehearse rollback before starting the core, routers and simulated radio. Check registration and packet delivery before closing the deployment. A failed check stops progression.">
</picture>

## Prepare a new live run

The trials used an independent supervisor alongside the [controller](../../tools/reference_pilot.py) for resource limits and cancellation. Supply equivalent supervision and runtime bundles separately before a live run.

Set `core` to the [pinned core checkout](../sources.md). Run this read-only review from the project root with images in Docker’s default local context.

```bash
project="sa-ref-$(python3 -B -c 'import secrets; print(secrets.token_hex(8))')"
python3 -B -m tools.reference_plan "$core" "$project"
```

Continue with the routed checks only if the core inventory passes.

| Before startup | Required observation |
| --- | --- |
| [Inputs](../sources.md) | Clean source tree, matching build and procedure hashes, pinned local images, verified radio and router runtimes. |
| [Isolation](../../tools/reference_plan.py) | Local Docker Compose access, no existing containers, leases, published ports or [address conflicts](../architecture/transport.md#which-routes-change). |
| Radio and observation | [Device worker](../../tools/rfsim.py) with `NET_ADMIN` and TUN access, scoped captures, owner-only storage, independent baseline and continuous monitoring. |
| Recovery | Pass the [N3 rollback checks](../../tools/n3_rehearsal.py) and [link rehearsals](../../tools/transport_rehearsal.py). [Link trials](../../tools/transport_control.py) also require the two-router fixture and [size sweep](../verification/packet-size.md). |

## Startup and service

<details>
<summary>Inputs for a supervised run</summary>

The supervisor supplies the idle observation, reviewed probe tree and pinned core and radio checkouts. It starts [the controller](../../tools/reference_pilot.py) with those inputs and one trial profile. Running the controller alone omits independent resource monitoring.

| Controller input | Purpose |
| --- | --- |
| `--rfsim`, `--probe-tree`, `--ospf` | Select the radio source, frozen probe build and routed access. |
| `--assurance` | N3 trials use a routed rollback proof with `--fixture`. Start a control, then a rehearsal. Pair each recovery run with its control and the approved rehearsal. |
| `--protection` | Link trials use the router fixture and `--size-run`. Follow the control and pilot with three new deployments. |
| `--control`, `--rehearsal` | Reference the closed prerequisite records for the selected fault. |

Review each closed record before starting another run. The [deployment sequence](../verification/method.md#controls-and-session-continuity) separates pilots from scored trials.

</details>

1. Verify subscriber initialization, core readiness, both OSPF adjacencies **Full** and primary forwarding in both directions.
2. Check radio synchronization, registration and the IPv4 session. Verify [return routing through the UPF](../../tools/reference_observe.py). Reject any [device route bypassing the tunnel](../../tests/integration/test_reference_boundary.py).
3. Confirm all eight captures before traffic. Review a healthy control and an unscored pilot before each fault series. Keep [uplink tests](../verification/uplink-results.md) separate.

## Fault recovery and teardown

<picture>
  <source media="(max-width: 660px)" srcset="../figures/recovery-actions-narrow.png">
  <img src="../figures/recovery-actions.png" alt="Separate trials block N3 at 30 seconds and remove the rule at 35, or lower the primary link at 30 and raise it at 50. Emergency deadlines are 37 and 52 seconds respectively. Each run ends with verified cleanup.">
</picture>

| Symptom | First check |
| --- | --- |
| Registered device, missing echoes | Trace a numbered request from the device to both routers, the UPF and the server. Inspect the [N3 guard](../../tools/n3_control.py). |
| Primary link up, traffic still on backup | Check OSPF Hello packets, neighbor state and both forwarding tables. [Trial B](../verification/transport-failover.md) shows the delay. |

On overheating, resource shortage or lost observation, cancel through the supervisor. Keep guards and observers running. Emergency restoration invalidates the measurement.

Confirm rule removal or link restoration. Require closed captures with zero reported kernel drops. Verify [release of owned resources](../../tools/reference_resources.py). Compare inventories and block further runs on any unexplained change.

<details>
<summary>Analyze a closed run</summary>

Set `run` to the completed deployment directory. Use the matching reader once. It creates a new index and refuses to replace an existing one.

```bash
# N3 control, rehearsal or interruption
python3 -B -m tools.n3_trace "$run" --index "$run/correlation.jsonl"
```

```bash
# Link control, pilot or trial
python3 -B -m tools.transport_incident "$run" --index "$run/link-index.jsonl"
```

After the link series, supply the control and three scored trial identifiers in order. The [series reader](../../tools/transport_series.py) checks the retained packet indexes and compares the deployments.

```bash
python3 -B -m tools.transport_series "$link_control" "$trial_a" "$trial_b" "$trial_c"
```

</details>

---

[All guides](../README.md) · [Engineering decisions →](../decisions.md)
