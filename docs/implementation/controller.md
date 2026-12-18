# Python deployment controller

[Documentation index](../README.md) · Software implementation

Each routed trial starts with a fresh network. The [controller’s `pilot()` function](../../tools/reference_pilot.py) locks the deployment to one run, checks the selected build and trial prerequisites, and records which resources it can change.

<picture>
  <source media="(max-width: 660px)" srcset="../figures/controller-lifecycle-narrow.png">
  <img src="../figures/controller-lifecycle.png" alt="The controller validates inputs, creates the network under a separate cleanup process, starts observations and runs the workload. After the probes exit, the controller releases owned resources and checks restoration.">
</picture>

## What releases the first packet

The [sender](probe.md) binds its socket and waits. Python passes its assigned port to the echo server, verifies the listener and records both processes in the trial manifest. Only then does it signal the sender to start.

| Check | Required observation |
| --- | --- |
| [Resource ownership](../../tools/reference_resources.py) | `Scope.discover()` matches the created containers, networks and volumes to the deployment plan. |
| [Routing](../../tools/transport_routing.py) | Both OSPF adjacencies reach Full and both routers prefer the primary link before radio startup. |
| [Service path](../../tools/reference_boundary.py) | The device reaches the server through the 5G tunnel. The return route uses the user plane function. |
| [Workload](../../tools/reference_probe.py) | `workload()` verifies separate network namespaces for the sender and server. All eight [capture points](../architecture/routed-service.md) are in place. |

## Who reverses a fault

The supervisor checks that the radio, probes and capture processes are still running. It records the intended reversal on disk before authorizing the selected guard. A control run leaves the network unchanged.

<picture>
  <source media="(max-width: 660px)" srcset="../figures/fault-guards-narrow.png">
  <img src="../figures/fault-guards.png" alt="Separate runs start the fault 30 seconds after the first scheduled send. The N3 guard removes its block at 35 seconds. The link guard restores the primary interface at 50 seconds. Fallback deadlines are 37 and 52 seconds respectively.">
</picture>

The [N3 guard](../../tools/n3_guard.py) removes its own rule table at the base station and verifies the original policy. The [link guard](../../tools/transport_guard.py) restores the same primary interface on the site router and checks carrier state.

Both attempt reversal on cancellation or loss of the controller heartbeat. An emergency reversal fails the [N3](../../tools/n3_control.py) or [link](../../tools/transport_control.py) trial.

## Closing a deployment

On normal completion, [`observe()`](../../tools/reference_observe.py) requires each capture to close with zero reported kernel drops. The controller calls `Scope.release()` even on errors. A separate process can take over cleanup if the controller exits with an outstanding lease.

The [ownership test](../../tests/integration/test_reference_resources.py) changes a container’s owner label. Cleanup stops before issuing a removal command. The [operating guide](../operations/routed-service.md) covers reconciliation before another run.

## Source map

The controller starts probe traffic only after service activation. During cleanup, it uses the resource identities recorded for that run.

<picture>
  <source media="(max-width: 660px)" srcset="../figures/source-deployment-narrow.svg">
  <img src="../figures/source-deployment.svg" alt="The controller acquires a lease, starts the core and routed radio service, and starts probes after all eight captures are ready. Scope.discover() identifies owned containers, networks and volumes. Scope.release() handles cleanup after completion or error.">
</picture>

[Run controller](../../tools/reference_pilot.py) · [Core startup and observation](../../tools/reference_observe.py) · [OSPF routing](../../tools/transport_routing.py)

[Radio startup](../../tools/rfsim.py) · [Probe workload](../../tools/reference_probe.py) · [Resource ownership](../../tools/reference_resources.py)

[All source maps](../README.md#source-map)

---

[All guides](../README.md) · [Packet correlation →](packet-analysis.md)
