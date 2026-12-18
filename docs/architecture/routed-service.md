# Routed 5G service

[Documentation index](../README.md) · Network architecture

One software device reaches a private echo server through a simulated radio link, a pair of IP routers and a standalone 5G core. The base station has **no direct connection to the core network**. Even a single successful exchange must cross the routed backhaul.

<picture>
  <source media="(max-width: 660px)" srcset="../figures/routed-service-narrow.png">
  <img src="../figures/routed-service.png" alt="Eight numbered capture points on the routed deployment. The base station reaches the AMF and UPF through either of two transits. The SMF controls the UPF inside the core.">
</picture>

## What runs together

A Linux network namespace owns its interfaces and routes. Separate processes join the same namespace when they need to use or observe the same interface. The probe therefore sees the tunnel created by the software user equipment (UE).

<picture>
  <source media="(max-width: 660px)" srcset="../figures/placement-narrow.png">
  <img src="../figures/placement.png" alt="Four examples of network namespaces and the workers sharing their interfaces. The radio link joins the device to the base station. The two routers carry N2 and N3 traffic.">
</picture>

The [configuration renderer](../../tools/reference_config.py) supplies the core deployment. The [radio configuration](../../tools/rfsim_config.py) defines the access namespaces. The [launcher](../../tools/rfsim.py) starts the OpenAirInterface modems inside them. They exchange digital samples over TCP 4043 with band n78, 106 physical resource blocks and time-division duplexing. All components share one host.

## How a session becomes usable

A fresh device profile matches one provisioned subscriber. The base station (gNB) completes NG Setup with the access and mobility management function (AMF) before the device can register.

<details>
<summary>Radio, subscriber and core configuration</summary>

| Setting | Value in these trials |
| --- | --- |
| Simulated radio | Band n78, 106 resource blocks, numerology 1, virtual center frequency 3,319.68 MHz |
| Network | PLMN 999-70, tracking area 1 |
| Data service | IPv4, service type 1, no slice differentiator. The data network name `internet` identifies the private service. |
| Access security | NIA2 integrity with NEA0 null ciphering. Traffic was unciphered. |
| Core support | NRF and SCP support discovery and communication. AUSF, UDM and UDR handle authentication and subscriber data. NSSF and PCF support service selection and policy. |

</details>

<picture>
  <source media="(max-width: 660px)" srcset="../figures/service-activation-narrow.png">
  <img src="../figures/service-activation.png" alt="Logical order of radio access, registration and session setup. The AMF handles access signaling and the SMF installs forwarding state at the UPF.">
</picture>

| Interface | Endpoints | Evidence |
| --- | --- | --- |
| N2 | gNB ↔ AMF | NGAP over SCTP 38412 carries access and session signaling. |
| N4 | Session management function (SMF) ↔ user plane function (UPF) | PFCP over UDP 8805 installs forwarding rules. |
| N3 | gNB ↔ UPF | GTP-U over UDP 2152 carries the subscriber packet. |
| N6 | UPF ↔ private server | The server receives the inner datagram on UDP 46000. |

The [session analyzer](../../tools/reference_trace.py) checks the tunnel identifier for each direction against the setup messages. The [packet analyzer](../../tools/probe_trace.py) checks those identifiers on real traffic. Reusing an IPv4 address alone cannot establish session continuity.

## Which observations belong to one exchange?

The device tunnel (1), UPF (7) and server (8) see every complete exchange. The primary transit adds points 2 and 3, or the backup adds 4 and 5. The AMF (6) supplies separate control evidence. Five sites times two directions yield **ten matched packet observations**.

[Follow request 303](../implementation/packet-analysis.md) · [Inspect the routing plan](transport.md) · [Radio checks](../../tests/integration/test_rfsim.py)

## Source map

Read from top to bottom. The gNB establishes N2 with the AMF. The UE then registers through the gNB and requests an IPv4 session.

<picture>
  <source media="(max-width: 660px)" srcset="../figures/source-radio-narrow.svg">
  <img src="../figures/source-radio.svg" alt="rfsim_config.py configures n78 and rfsim.py starts the radio peers. The gNB sets up N2 with the AMF. UE radio access, NAS registration and IPv4 session setup follow. rfsim_trace.py correlates UE log milestones with NGAP signaling.">
</picture>

[Radio configuration](../../tools/rfsim_config.py) · [Radio startup](../../tools/rfsim.py) · [Signaling evidence](../../tools/rfsim_trace.py)

[All source maps](../README.md#source-map)

---

[All guides](../README.md) · [Routing and link protection →](transport.md)
