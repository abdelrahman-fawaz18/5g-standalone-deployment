# 5G Standalone deployment and service verification

This end-to-end 5G Standalone testbed traces traffic from a device to a private server through the radio access network, IP transport, and mobile core. When a link fails, it checks whether the device keeps its data session and measures how quickly application traffic resumes.

The deployment software configures the 5G core, provisions a subscriber, and sets up primary and backup IP paths between the base station and the core. The network runs on one Ubuntu host with a software device and a simulated radio link.

[Explore the interactive 5G deployment walkthrough](https://abdelrahman-elsayed.com/work/5g-standalone-deployment/)

A **custom C++ probe** sends a numbered UDP request every 100 ms. **Python scripts** disable the primary link and match packets across captures to identify the first successful exchange over the backup path.

<picture>
  <source media="(max-width: 540px)" srcset="docs/figures/network-narrow.png">
  <img src="docs/figures/network.png" alt="The OpenAirInterface device and base station reach the Open5GS core through two FRRouting routers. The primary link is blue and the backup is green.">
</picture>

In all three failover trials, **the device kept its 5G data session**. The first reply over the backup link arrived **within 209 ms** of link loss. The probe received 898 of 900 replies in each trial.

## Contents

[Technical documentation](docs/README.md) · [Source map](docs/README.md#source-map)

**Network**<br>
[Topology](#network-architecture) · [Session setup](#registration-and-session-setup) · [Packet path](#end-to-end-packet-journey)

**Fault investigations**<br>
[Link failover](#transport-failover) · [N3 block](#n3-interruption) · [Compare faults](#why-only-one-fault-triggered-failover)

**Verification**<br>
[Uplink tests](#uplink-performance) · [C++ & Python](#measurement-and-verification-software) · [Run guide](#reproducing-the-results)

## Network architecture

The base station and the mobile core sit on separate networks. The deployment [installs routes in both directions](tools/transport_runtime.py) so signaling and subscriber traffic must cross the site router and the core router.

<picture>
  <source media="(max-width: 660px)" srcset="docs/figures/routed-service-narrow.png">
  <img src="docs/figures/routed-service.png" alt="A software device and base station reach the 5G core through two routers with primary and backup links. The diagram highlights the AMF for access signaling, SMF for session control, and UPF for traffic to the echo server. The core also runs the NRF, SCP, AUSF, UDM, UDR, PCF, and NSSF. Numbers mark eight capture points.">
</picture>

**5G core.** The [deployment](tools/reference_observe.py) includes authentication, subscriber data, policy, and service discovery. Amber highlights the functions that handle access signaling (AMF), session control (SMF), and packet forwarding (UPF).

**Radio access.** The software device (UE) and base station (gNB) exchange digital radio samples over an isolated TCP connection. The C++ probe shares the device’s Linux network namespace and sends requests through its tunnel interface, `oaitun_ue1`, so they enter the radio stack.

**Transport.** Both routers use Open Shortest Path First (OSPF) to select the lower-cost link. They prefer the primary link (`p0`, cost 10) and switch to the backup (`p1`, cost 100) when the primary goes down. A failure of either router or the host would affect both paths.

### Signaling and subscriber traffic

- **Access signaling (N2).** The base station exchanges registration and session setup messages with the Access and Mobility Management Function (AMF).
- **Session control (N4).** The Session Management Function (SMF) installs forwarding rules in the User Plane Function (UPF). This exchange stays inside the core.
- **Data delivery (N3 and N6).** The base station tunnels the subscriber’s packet to the UPF over N3. The UPF removes the tunnel header and forwards the original packet over N6 to the private echo server. Replies return through the UPF.

<details>
<summary>Interface addresses, protocols, and routing</summary>

The addresses below belong to the isolated test network. The base station uses different interfaces for radio samples and routed traffic.

| Link | Endpoints | Traffic |
| --- | --- | --- |
| RFsim | UE `10.63.0.3` ↔ gNB `10.63.0.2` | Radio samples over TCP 4043 |
| N2 | gNB `10.64.0.2` ↔ AMF `172.28.0.12` | NGAP over SCTP 38412 |
| N3 | gNB `10.64.0.2` ↔ UPF `172.28.0.19` | GTP-U over UDP 2152 |
| N4 | SMF `172.28.0.18` ↔ UPF `172.28.0.19` | PFCP over UDP 8805 |
| N6 | UPF `10.62.0.2` ↔ server `10.62.0.10` | UDP echo on port 46000 |

The site router (`10.64.0.1`) and core router (`172.28.0.30`) form OSPF adjacencies in area 0 on two point-to-point links. The primary uses `10.65.0.0/30` and the backup uses `10.65.0.4/30`. Both can carry routing messages even when only the primary carries subscriber traffic.

</details>

### Where packets are captured

The device tunnel (1), UPF (7), and echo server (8) record subscriber traffic. Both ends of the primary link (2 and 3) and backup link (4 and 5) record transit traffic. The AMF (6) and UPF (7) also capture signaling so the analysis can check session state separately from packet delivery.

[Network design](docs/architecture/routed-service.md) · [Address plan and routes](tools/transport_plan.py) · [OSPF configuration](tools/transport_ospf.py) · [Packet matching](tools/transport_incident.py) · [Transport tests](tests/integration/test_transport.py)

## Registration and session setup

The [deployment controller](tools/reference_pilot.py) built a fresh network for each of the ten runs in the N3 and failover series. It paired a new device profile with a matching subscriber record in the core. Before the base station connected, the [routing checks](tools/transport_routing.py) confirmed that both OSPF adjacencies had reached the Full state and both routers preferred the primary path.

Once the device registered and established an IPv4 data session, the [probe controller](tools/reference_probe.py) checked the routes in both directions. It would stop the trial if the device had any route to the private server that bypassed the 5G tunnel.

<picture>
  <source media="(max-width: 660px)" srcset="docs/figures/service-activation-narrow.png">
  <img src="docs/figures/service-activation.png" alt="Simplified call flow. The base station connects to the AMF. The device registers and requests a data session. The SMF programs the UPF over N4 and the base station exchanges tunnel information with the AMF over N2. The request and reply travel through the base station and UPF to the private server and back.">
</picture>

The [session analyzer](tools/reference_trace.py) matched the uplink and downlink tunnel identifiers in the N2 and N4 setup messages. The [packet analyzer](tools/probe_trace.py) then checked that the N3 traffic used the correct identifier in each direction.

In each of the **three uninterrupted control runs**, the device received **900 of 900 replies** over the primary path. The remaining deployments covered two pilots, two N3 interruptions, and three primary-link failures. The [controller](tools/reference_resources.py) removed each deployment before starting the next.

<details>
<summary>How the tunnel identifiers match across N2, N4, and N3</summary>

The receiving end of a GTP-U tunnel supplies its tunnel endpoint identifier (TEID). Each direction has a separate check.

| Direction | Setup evidence | Packet check |
| --- | --- | --- |
| Uplink | The UPF returns its TEID to the SMF on N4. The AMF passes it to the base station on N2. | Packets from the base station to the UPF carry that TEID. |
| Downlink | The base station returns its TEID to the AMF on N2. The SMF supplies it to the UPF in an N4 update. | Packets from the UPF to the base station carry that TEID. |

The [capture tests](tests/integration/test_probe_trace.py) change the tunnel identifier while leaving the application payload intact. The analyzer rejects the packet.

</details>

[Session setup](docs/architecture/routed-service.md#how-a-session-becomes-usable) · [Deployment records](docs/verification/method.md#controls-and-session-continuity)

## End-to-end packet journey

The probe numbers each request in sequence. In [failover trial B](#transport-failover), **request 303** was the first to cross the backup link in both directions.

<picture>
  <source media="(max-width: 660px)" srcset="docs/figures/request-303-narrow.png">
  <img src="docs/figures/request-303.png" alt="Request 303 crossed the device tunnel, site router, core router, UPF, and server in frames 603, 39, 39, 639, and 601. The reply returned in reverse order in frames 602, 640, 40, 40, and 604. Both routers recorded the exchange on backup link p1.">
</picture>

Each capture numbers its own frames. The device recorded request 303 in frame 603 and the server recorded it in frame 601. At **both ends of the backup link**, frame 39 carried the request and frame 40 carried the reply.

### What changes inside the N3 tunnel

The device addresses its packet to the echo server. The base station adds an outer IP header, UDP, and GTP-U so the routers can forward the packet to the UPF. The UPF removes those headers and forwards the inner packet to the server on UDP port 46000.

<picture>
  <source media="(max-width: 660px)" srcset="docs/figures/n3-packet-narrow.png">
  <img src="docs/figures/n3-packet.png" alt="On the uplink, the device sends an IPv4 packet containing UDP and a 128-byte payload. Between the base station and UPF, outer IPv4, UDP port 2152, and GTP-U headers surround that packet. The server receives the same payload without the tunnel headers.">
</picture>

On the return trip, the UPF adds the downlink tunnel headers and the base station removes them before delivering the reply to the device.

[Packet-size measurements](docs/verification/packet-size.md) · [Recorded exchange](docs/implementation/packet-analysis.md#ten-observations-of-one-exchange) · [How the software matches packets](#measurement-and-verification-software)

[↑ Contents](#contents)

## Transport failover

The site router disabled its primary interface 30 seconds into each 90-second trial and restored it at 50 seconds. Both routers detected carrier loss on the virtual link, so they could switch routes without waiting for the 40-second OSPF dead timer to expire.

The device kept its 5G data session and received **898 of 900 replies** in each of the three failover trials. Requests 301 and 302 went unanswered in all three.

### Routing and application recovery in failover trial B

<picture>
  <source media="(max-width: 660px)" srcset="docs/figures/primary-link-loss-narrow.png">
  <img src="docs/figures/primary-link-loss.png" alt="Failover trial B. From primary link loss, both routers detected carrier loss within 7.467 ms and selected the backup within 134.050 ms. The device received reply 303 within 208.804 ms. Replies 300 and 303 arrived 303.771 ms apart. The round trip for request 303 took 9.836 ms.">
</picture>

Both routers selected the backup within **134.050 ms** of link loss. The device received reply 303 within **208.804 ms** of the same event. That second interval includes the wait for the next successful probe.

The reply gap began before the failure, when reply 300 arrived. The round trip began after the failure, when the device sent request 303. Both ended when reply 303 arrived.

Only the device recorded requests 301 and 302. It sent 301 about 1 ms before the earliest possible shutdown. Neither request reached the first transit capture, so the exact discard point remains unknown.

### Why the primary took longer to return in trial B

Trials A and C switched back to the primary at request 503. Trial B switched back at request 603. **All 100 intervening requests succeeded on the backup link.**

<picture>
  <source media="(max-width: 660px)" srcset="docs/figures/return-to-primary-narrow.png">
  <img src="docs/figures/return-to-primary.png" alt="Every request from 303 through 900 succeeded in all three trials. In A and C the backup carried requests 303 through 502. In B it carried requests 303 through 602. All remaining exchanges used the primary.">
</picture>

In trial B, both routers detected the restored link within 23.436 ms. The first OSPF Hello from each router omitted its neighbor. Each router listed its peer in the next Hello, and database synchronization began about ten seconds after the first Hello. The delay matches one configured Hello interval.

<details>
<summary>Trial timings and recovery criteria</summary>

All times are in milliseconds. First and tenth refer to backup replies after link loss. Return is the first primary reply after link restoration. These three times are upper bounds. Gap is the longest measured interval between successive replies at the device.

| Interval | Trial A | Trial B | Trial C |
| --- | ---: | ---: | ---: |
| First | 205.366 | 208.804 | 204.817 |
| Tenth | 1104.632 | 1103.647 | 1103.762 |
| Gap | 300.646 | 303.771 | 300.578 |
| Return | 207.194 | 10205.730 | 204.616 |

In failover trial B, requests 303–312 formed the first sequence of ten consecutive timely replies on the backup link.

</details>

[Trial record](docs/verification/transport-failover.md#all-three-scored-link-failures) · [Link control](tools/transport_guard.py) · [Recovery criteria](tools/transport_incident.py) · [Trial analysis](tools/transport_series.py) · [Analysis tests](tests/integration/test_transport_series.py)

## N3 interruption

Both transport links stayed up, but the device stopped receiving replies. For five seconds, a temporary rule at the base station blocked the N3 tunnel carrying subscriber traffic. The rule dropped packets **before they reached the site router**, so switching to the backup link could not restore delivery.

<picture>
  <source media="(max-width: 660px)" srcset="docs/figures/n3-block-narrow.png">
  <img src="docs/figures/n3-block.png" alt="The base station blocked N3 traffic before it reached either router. N2 signaling remained active and the primary route stayed selected. The device sent 79 requests well inside the two blocked intervals. Neither transport link, the UPF, nor the echo server recorded any of them.">
</picture>

**Packet evidence.** Across two trials, 100 requests went unanswered. To avoid ambiguity while the rule changed, the analysis excluded half a second at each end of the block. That left 40 requests in trial A and 39 in trial B. **None of the 79 appeared on either transport link, at the UPF, or at the echo server.**

**Session continuity.** The N2 signaling association, the subscriber session, and the tunnel identifiers stayed intact. The primary route remained selected throughout both trials. Traffic resumed on that same route when the rule was removed.

### Why request 352 sets the recovery time

In N3 trial B, request 351 counted toward the 851 successful exchanges. The device sent it while the rule was being removed, so the timestamps could not establish whether the block had already cleared at send time.

<picture>
  <source media="(max-width: 660px)" srcset="docs/figures/n3-recovery-narrow.png">
  <img src="docs/figures/n3-recovery.png" alt="Request 350 went unanswered in both trials. Request 351 received a reply only in trial B, where the device sent it during rule removal. In both trials, requests 352 through 361 received ten consecutive timely replies.">
</picture>

In both N3 trials, requests 352–361 were the first ten consecutive successful exchanges sent after confirmed removal. Reply 352 arrived **within 105.270 ms of rule removal**. This interval excludes the five seconds the block was active.

<details>
<summary>Trial results and measurement boundaries</summary>

Each trial sent 900 requests at 100 ms intervals. The rule was scheduled from second 30 to second 35. The unanswered ranges refer to request numbers.

| Measurement | Trial A | Trial B |
| --- | ---: | ---: |
| Replies | 849/900 | 851/900 |
| Unanswered | 301–351 | 302–350 |
| First (ms) | 104.305 | 105.270 |
| Tenth (ms) | 1005.265 | 1004.856 |
| Reply gap (ms) | 5196.991 | 5002.048 |

The times for replies 352 (first) and 361 (tenth) are upper bounds measured from rule removal. The reply gap includes the time the block was active.

Requests 307–346 in A and 307–345 in B fell inside the measurement window. The base station’s outbound drop counter increased in both trials. The rule covered both directions, but the echo server could only reply to requests it received. These observations establish uplink blocking. A separate downlink source would be needed to verify the reverse direction independently.

</details>

[Trial record](docs/verification/n3-interruption.md#both-scored-n3-interruptions) · [Base station rule](tools/n3_guard.py) · [Session and recovery checks](tools/n3_trace.py) · [Boundary tests](tests/integration/test_n3.py)

## Why only one fault triggered failover

In all five trials, the device stayed registered, its data session remained active, and the backup link was available. The site router could reroute traffic around a failed link. It could do nothing for packets blocked at the base station.

<picture>
  <source media="(max-width: 660px)" srcset="docs/figures/fault-comparison-narrow.png">
  <img src="docs/figures/fault-comparison.png" alt="Each of the three link failures left requests 301 and 302 unanswered. Request 303 returned via the backup. The N3 block stopped traffic before either route. Request 303 went unanswered in both N3 trials, which missed 51 and 49 replies respectively.">
</picture>

**Request 303** crossed the backup link in both directions in all three failover trials. In the two N3 trials, only the device recorded it. Replies resumed on the primary link when the base station removed the block.

[↑ Contents](#contents)

## Uplink performance

One software device sustained **1 Mbit/s** in four separate deployments. In each measured minute, the server received **7,500 of 7,500 UDP datagrams**. All **600 probe replies** matched their requests and arrived within the two-second deadline.

The device sent background traffic at 0.25, 0.5, and 1 Mbit/s while a C++ probe measured round-trip time over the same 5G session. Both transport links stayed healthy. All traffic followed the primary route.

<picture>
  <source media="(max-width: 660px)" srcset="docs/figures/uplink-measurement-narrow.png">
  <img src="docs/figures/uplink-measurement.png" alt="The software UE sends 1,000-byte UDP datagrams to the private server. A separate 128-byte probe makes a round trip every 100 ms. The comparison uses seconds 15 through 75 of each 90-second run.">
</picture>

### Round-trip time under load

Each point shows the 95th percentile (p95) for one deployment. In run 4, sorting the 600 round-trip times from fastest to slowest puts **7.759 ms** in position 570. Runs 1 and 8 used the probe alone to measure latency before and after the load tests.

<picture>
  <source media="(max-width: 660px)" srcset="docs/figures/uplink-latency-narrow.png">
  <img src="docs/figures/uplink-latency.png" alt="Probe p95 round-trip time was 8.374 ms before load, 8.298 ms at 0.25 Mbit/s, and 8.040 ms at 0.5 Mbit/s. The four runs at 1 Mbit/s recorded 7.759, 7.662, 8.370, and 7.701 ms. The final probe-only run recorded 8.809 ms.">
</picture>

At 1 Mbit/s, p95 ranged from **7.662 to 8.370 ms**. The spread across those four runs (0.708 ms) exceeded the difference between the two lower rates (0.258 ms). With only one run at each lower rate, the measurements cannot establish how load affected latency.

The series stopped at the planned 1 Mbit/s limit. Maximum uplink capacity and failover under load remain unmeasured.

<details>
<summary>Per-run measurements and packet accounting</summary>

Each deployment used one simulated radio link with 106 physical resource blocks. Each loaded run required at least 99% background delivery and at least 594 timely, matching replies out of 600.

The packet count covers distinct datagrams sent from second 15 up to, but excluding, second 75. The receiver counted the first arrival of each through second 80. Both p95 columns report milliseconds. The middle 60 seconds cover 600 probes, and the full 90 seconds cover 900.

| Run | Mbit/s | Packets | 60 s p95 | 90 s p95 |
| --- | ---: | ---: | ---: | ---: |
| 1 | 0 | — | 8.374 | 8.383 |
| 2 | 0.25 | 1,875 | 8.298 | 8.344 |
| 3 | 0.5 | 3,750 | 8.040 | 8.121 |
| 4 | 1 | 7,500 | 7.759 | 7.954 |
| 5 | 1 | 7,500 | 7.662 | 7.960 |
| 6 | 1 | 7,500 | 8.370 | 8.371 |
| 7 | 1 | 7,500 | 7.701 | 7.814 |
| 8 | 0 | — | 8.809 | 8.697 |

The server received all **35,625** distinct datagrams sent across the six loaded comparison windows. Packet sequence numbers and payload hashes matched across five capture points along the route.

At the highest rate, 7,500 × 1,000 bytes × 8 bits/byte ÷ 60 seconds = **1 Mbit/s**. This includes the iperf3 payload header and excludes tunnel overhead and probe traffic.

Across all eight runs, the device received all **4,800** expected replies in the comparison windows and all **7,200** across the full runs. Each reply matched the request and met its deadline.

</details>

[Measurement procedure](docs/verification/uplink-results.md#uplink-method) · [Run records](docs/verification/uplink-results.md#measurements-by-run) · [Traffic profile](tools/load_profile.py) · [Packet accounting](tools/load_trace.py) · [Latency calculation](tools/load_review.py) · [Tests](tests/integration/test_load.py)

## Measurement and verification software

The [Python controller](tools/reference_probe.py) starts the C++ probe and echo server, monitors [packet capture](tools/reference_observe.py), and supervises the scheduled [link failure](tools/transport_guard.py) or [N3 block](tools/n3_guard.py). The probe measures delivery and delay at the device. Python verifies which route carried each exchange.

### C++ probe and echo server

The [sender](src/probe/sender.cpp) pairs each sequence number with a **16-byte run ID**. That lets the analyzer distinguish [request 303](#end-to-end-packet-journey) in one deployment from the same sequence number in another.

<picture>
  <source media="(max-width: 660px)" srcset="docs/figures/probe-payload-narrow.png">
  <img src="docs/figures/probe-payload.png" alt="The 128-byte UDP payload contains a 48-byte header and 80 bytes of test data. The run ID occupies bytes 8–23, the sequence occupies bytes 24–31, and the timestamp occupies bytes 32–39. Sequence 303 is encoded as 00 00 00 00 00 00 01 2F in hexadecimal.">
</picture>

The [echo server](src/probe/echo.cpp) returns the payload unchanged. The sender checks the source IP address and port, validates the header and checksum, and compares all 128 bytes with the original request. Only the first valid reply contributes a round-trip time.

The sender timestamps the packet before encoding it. The [socket code](src/probe/socket.cpp) measures the round trip separately, using the device’s monotonic clock for both readings. This excludes packet preparation and requires no clock synchronization with the server.

<picture>
  <source media="(max-width: 660px)" srcset="docs/figures/probe-clock-narrow.png">
  <img src="docs/figures/probe-clock.png" alt="In failover trial B, the sender wrote a timestamp into request 303 before starting the round-trip timer. The interval from just before sendto to just after recvmsg was 9.836 ms on the device’s monotonic clock.">
</picture>

### Python packet analysis and recovery checks

The [packet analyzer](tools/probe_trace.py) reconstructs each payload from the sender’s log and matches it against the captures. The [transport analysis](tools/transport_incident.py) records the link and frame number seen at each router in each direction.

To confirm failover, the analyzer looks for **ten consecutive timely replies** to requests sent after the link change. Each request and its reply must appear at both ends of the intended link. The analyzer measures from the earliest possible link change to the first of those replies, giving an upper bound on recovery time.

<details>
<summary>How the tests handle late, duplicate, and invalid replies</summary>

The [C++ receipt tests](tests/codec/exchange_check.cpp) exercise the two-second deadline and check that a duplicate cannot replace the original reply time.

| Result | Test input |
| --- | --- |
| Timely | First valid reply at exactly 2 s |
| Late | First valid reply at 2 s + 1 ns |
| Duplicate | Another valid copy after a timely reply |
| Invalid | Reply from the wrong endpoint |

The [Python packet tests](tests/integration/test_probe_trace.py) check that a stale run ID, altered payload, or incorrect tunnel identifier fails verification. In one [route test](tests/integration/test_transport_protection.py), changing only the return link at the core router moves the first qualifying reply from 302 to 303 in the synthetic data.

</details>

[Packet encoding](src/probe/wire.cpp) · [Reply handling](src/probe/exchange.cpp) · [Capture matching](tools/transport_trace.py) · [Trial analysis](tools/transport_series.py) · [Cross-language tests](tests/codec/oracle.py)

## Reproducing the results

### Local software checks

The [probe tests](CMakeLists.txt) exercise packet encoding, reply handling, UDP sockets, and packet sizes without starting the 5G network. A [separate build](docs/operations/build-and-test.md#independent-build-check) produced binaries identical to those used in the fault trials.

### Offline replay

The [replay tool](tools/release_review.py) reproduced the results of the ten routed deployments and the earlier uplink series. The [offline procedure](docs/operations/build-and-test.md#offline-review) requires the original packet captures and run records, which stay outside Git.

### Live deployment

The core configuration adapts the Compose manifest, image versions, and templates from the [Cloud-Native 5G Core Platform](https://github.com/abdelrahman-fawaz18/cloud-native-5g-core-platform/tree/fd7b03444dd2285ee72f38aac4716a7fd3741889). The [operating guide](docs/operations/routed-service.md#prepare-a-new-live-run) covers provisioning, startup, traffic checks, fault recovery, and teardown.

[Build and replay results](docs/verification/method.md#build-and-replay-evidence)

[↑ Contents](#contents)
