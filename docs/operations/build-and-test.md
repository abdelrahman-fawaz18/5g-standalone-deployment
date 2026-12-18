# Build and test

[Documentation index](../README.md) · Operations

The local suite runs the C++ programs over loopback and checks the Python analyzers against controlled inputs. Reproducing a recorded measurement requires the original captures. Running a new experiment requires a [prepared deployment](routed-service.md).

<picture>
  <source media="(max-width: 660px)" srcset="../figures/check-scope-narrow.png">
  <img src="../figures/check-scope.png" alt="Source and a Linux toolchain support local software checks. The reporting reader needs a retained archive to replay decisions. A supervised deployment generates fresh evidence.">
</picture>

## Local software checks

Use Linux with Bash, CMake 3.20 or later, Ninja, a C++17 compiler, static C and C++ libraries, and Python 3.12 with PyYAML. The Python tests require TShark to decode synthetic packet captures. Leave UDP port 46000 free on loopback. Run from the repository root as a regular user.

```bash
(
  set -eu
  build=$(mktemp -d)
  echo "$build"
  cmake -S . -B "$build" -G Ninja \
    -DCMAKE_BUILD_TYPE=Release -DCMAKE_CXX_FLAGS=
  cmake --build "$build" --parallel 2
  ctest --test-dir "$build" --no-tests=error --output-on-failure
  python3 -B -m unittest discover -s tests/integration -v
)
```

Keep the printed build directory for diagnosis. Expect all four [CTest targets](../../CMakeLists.txt) to pass and Python to finish with `OK`.

| Check | What a failure points to |
| --- | --- |
| [Wire format](../../tests/codec/oracle.py) | C++ and Python disagree on the encoded bytes. |
| [Reply accounting](../../tests/codec/exchange_check.cpp) | The sender misclassifies a reply or counts it twice. |
| [UDP sockets](../../tests/codec/socket_check.py) | The local sender, responder or socket binding failed. |
| [Packet sizes](../../tests/codec/mtu_check.py) | The two endpoints disagree on the loopback sweep. [Routed fragmentation](../verification/packet-size.md) requires separate evidence. |

## Independent build check

The [build tool](../../tools/probe_build.py) recorded the source and binary hashes for the fault trials. A separate rebuild passed four CTests and 160 Python tests. All three executables, `sa-probe`, `sa-echo` and `sa-mtu`, matched the measured binaries byte for byte. The later reporting revision passed 166 Python tests, including six [archive checks](../../tests/integration/test_release_review.py).

## Offline review

The manifest, captures and run records stay outside Git. Some paths depend on the original checkout location. With that archive in place, use Python 3.12 and TShark 4.2.2 to run the [reader](../../tools/release_review.py) from the reporting checkout.

```bash
python3 -B -m tools.release_review
```

The reader verified **6,190 files** and reproduced the HTTP reference, ten routed deployments and nine uplink records, including pilots. Success ends with `Archive replay complete. No live test or release approval.` On a mismatch, preserve the original bytes and check the reported input or reader version.

---

[All guides](../README.md) · [Deploy and recover →](routed-service.md)
