# Sources and attribution

[Documentation index](README.md) · Decisions and sources

The [Cloud-Native 5G Core Platform](https://github.com/abdelrahman-fawaz18/cloud-native-5g-core-platform/tree/fd7b03444dd2285ee72f38aac4716a7fd3741889) supplies the Compose manifest, image versions, core configuration templates and subscriber initialization. This deployment adapts those inputs for a routed access network and adds the controller, probe, fault guards and packet analysis.

<picture>
  <source media="(max-width: 660px)" srcset="figures/source-lineage-narrow.png">
  <img src="figures/source-lineage.png" alt="The inherited Compose configuration supplies the core. OpenAirInterface runs the software radio pair and FRRouting supplies two routers. Project software controls the deployment and checks each exchange.">
</picture>

## Software inputs

| Component | Integration and checks |
| --- | --- |
| Core platform · `fd7b03444dd2` | The [reader](../tools/reference_plan.py) verifies committed inputs and local images. The [renderer](../tools/reference_config.py) creates matching device and database credentials for a fresh subscriber. The core runs Open5GS 2.7.7 and MongoDB 8.0.28. |
| [OpenAirInterface](https://github.com/OPENAIRINTERFACE/openairinterface5g/tree/3d5e648816bfeea5f7c05f3672fbf174b22c04d7) · `3d5e648816bf` | [Paired templates](../tools/rfsim_config.py) configure the software device and base station for RFsim. A [runtime manifest](../locks/rfsim-runtime.sha256) pins executables and libraries. |
| [FRRouting 8.4.4](../locks/transport-build.sha256) | The [local build](../tools/transport_build.sh) narrows the capabilities requested by Zebra and ospfd. The [router manifest](../locks/transport-runtime.sha256) identifies the resulting runtime. |
| [iperf3 3.19.1](../tools/load_prepare.py) | The [benchmark runtime](../locks/load-runtime.sha256) supplies background UDP traffic for the separate [uplink series](verification/uplink-results.md). |

The UERANSIM image provides the device and base station network namespaces. Its radio programs stay stopped during routed trials. OpenAirInterface workers join those namespaces.

The core platform uses Apache 2.0 and maintains [third-party notices](https://github.com/abdelrahman-fawaz18/cloud-native-5g-core-platform/blob/fd7b03444dd2285ee72f38aac4716a7fd3741889/THIRD_PARTY_NOTICES.md). Each upstream component retains its own license and notices.

## Reading the packet evidence

| Observation | Protocol reference |
| --- | --- |
| [Session setup](architecture/routed-service.md) and tunnel identifiers on N2 and N4 | [TS 38.413 · NGAP](https://www.etsi.org/deliver/etsi_ts/138400_138499/138413/17.08.00_60/ts_138413v170800p.pdf) and [TS 29.244 · PFCP](https://www.etsi.org/deliver/etsi_ts/129200_129299/129244/17.10.00_60/ts_129244v171000p.pdf) |
| [N3 packets](implementation/packet-analysis.md) matched to the session in each direction | [TS 29.281 · GTP-U](https://www.etsi.org/deliver/etsi_ts/129200_129299/129281/17.05.00_60/ts_129281v170500p.pdf) |
| [Neighbor discovery and route selection](architecture/transport.md) after link restoration | [RFC 2328 · OSPFv2](https://www.rfc-editor.org/rfc/rfc2328.html) |

The [measurement criteria](verification/method.md) define success for this deployment. Protocol references help interpret the captures. Certification lies outside the scope of these trials.

[Core input tests](../tests/integration/test_reference_plan.py) · [Radio integration tests](../tests/integration/test_rfsim.py) · [Routing tests](../tests/integration/test_transport_ospf.py)

---

[All guides](README.md) · [Routed 5G service →](architecture/routed-service.md)
