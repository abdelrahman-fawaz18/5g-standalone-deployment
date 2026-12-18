# Third-party software notices

The [Apache License 2.0](LICENSE) covers the original work in this repository. The deployment uses separately obtained software and configuration templates under their respective licenses. This repository includes source code, documentation and checksum manifests. It does not distribute container images, compiled dependencies or generated configurations.

## Deployment inputs

The [Cloud-Native 5G Core Platform](https://github.com/abdelrahman-fawaz18/cloud-native-5g-core-platform/blob/fd7b03444dd2285ee72f38aac4716a7fd3741889/LICENSE) supplies the Compose configuration, image versions and subscriber initialization at revision `fd7b03444dd2`. Its [third-party notices](https://github.com/abdelrahman-fawaz18/cloud-native-5g-core-platform/blob/fd7b03444dd2285ee72f38aac4716a7fd3741889/THIRD_PARTY_NOTICES.md) cover the core platform. The [source guide](docs/sources.md) explains how this deployment uses those inputs.

| Component | Role in this deployment | Upstream terms |
| --- | --- | --- |
| OpenAirInterface · `3d5e648816bf` | RFsim UE and gNB, including the templates read by the radio configuration tool | [Collaborative Standards Software License 1.0](https://github.com/openairinterface/openairinterface5g/blob/3d5e648816bfeea5f7c05f3672fbf174b22c04d7/LICENSE) |
| Open5GS 2.7.7 | 5G core network functions | [GNU AGPL v3](https://github.com/open5gs/open5gs/blob/v2.7.7/LICENSE) |
| MongoDB 8.0.28 | Subscriber database | [Server Side Public License v1](https://github.com/mongodb/mongo/blob/r8.0.28/LICENSE-Community.txt) |
| UERANSIM 3.2.8 | Container images provide the UE and gNB network namespaces for the routed trials | [Upstream license](https://github.com/aligungr/UERANSIM/blob/v3.2.8/LICENSE) |
| FRRouting 8.4.4 | Zebra and OSPF routing on the two transport paths | [FRRouting COPYING](https://github.com/FRRouting/frr/blob/frr-8.4.4/COPYING) and individual source file notices |
| libyang 2.1.30 | FRRouting runtime dependency | [BSD terms](https://github.com/CESNET/libyang/blob/v2.1.30/LICENSE) |

## Measurement and analysis

| Component | Role in this deployment | Upstream terms |
| --- | --- | --- |
| iperf3 3.19.1 | Uplink traffic generation | [License and notices](https://github.com/esnet/iperf/blob/3.19.1/LICENSE) |
| tcpdump | Packet capture | [BSD terms](https://github.com/the-tcpdump-group/tcpdump/blob/master/LICENSE) |
| TShark 4.2.2 | Packet decoding for analysis and synthetic capture tests | [Wireshark COPYING](https://github.com/wireshark/wireshark/blob/v4.2.2/COPYING) |
| PyYAML | Configuration parsing and rendering | [MIT license](https://github.com/yaml/pyyaml/blob/main/LICENSE) |
