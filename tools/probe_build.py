"""Freeze the reviewed index, build the static executables and test that exact source."""

import hashlib
import json
import os
from pathlib import Path
import subprocess
import tarfile

from tools.reference_config import private
from tools.reference_plan import read, require


def freeze():
    tree = read("git", "write-tree")
    require(not read("git", "diff", "--name-only") and
            not read("git", "ls-files", "--others", "--exclude-standard"), "unreviewed sources")
    parent = Path.cwd() / ".private" / "reviews"
    private(parent.parent)
    private(parent)
    root = parent / tree
    root.mkdir()
    print("Candidate", tree, flush=True)
    with (root / "candidate.tar").open("xb") as out:
        subprocess.run(["git", "archive", "--format=tar", tree], stdout=out, check=True, timeout=30)
    source = root / "source"
    source.mkdir()
    with tarfile.open(root / "candidate.tar") as bundle:
        bundle.extractall(source, filter="data")
    build = root / "build"
    with (root / "tests.log").open("xb") as out:
        def run(*args):
            subprocess.run(args, cwd=source, stdout=out, stderr=subprocess.STDOUT, timeout=100, check=True)

        run("cmake", "-S", ".", "-B", build, "-G", "Ninja", "-DCMAKE_BUILD_TYPE=Release",
            "-DCMAKE_CXX_FLAGS=", "-DCMAKE_EXPORT_COMPILE_COMMANDS=ON")
        run("cmake", "--build", build, "--parallel", "2")
        run("ctest", "--test-dir", build, "--no-tests=error", "--output-on-failure")
        run("python3", "-B", "-m", "unittest", "discover", "-s", "tests/integration", "-v")
        run("c++", "--version")
        run("cmake", "--version")
        run("ninja", "--version")
        run("python3", "--version")
        run("tshark", "--version")
    hashes = {}
    for name in ("sa-probe", "sa-echo", "sa-mtu"):
        path = build / name
        require("NEEDED" not in read("readelf", "-d", str(path)), "dynamic dependency")
        hashes[name] = hashlib.sha256(path.read_bytes()).hexdigest()
    with (root / "dependencies.sha256").open("x") as out:
        for lib in ("libc.a", "libstdc++.a", "libgcc.a", "libgcc_eh.a", "libm.a"):
            path = Path(read("c++", "-print-file-name=" + lib)).resolve(strict=True)
            print(hashlib.sha256(path.read_bytes()).hexdigest(), "", str(path), file=out)
    (root / "binaries.json").write_text(json.dumps(hashes, indent=2))
    with (root / "freeze.sha256").open("x") as out:
        for name in ("candidate.tar", "tests.log", "binaries.json", "dependencies.sha256",
                     "build/compile_commands.json", "build/build.ninja", "build/sa-probe", "build/sa-echo", "build/sa-mtu",
                     "source/docs/verification/probe-baseline.md"):
            print(hashlib.sha256((root / name).read_bytes()).hexdigest(), "", name, file=out)
    print("Archived Release build and tests complete.", flush=True)


if __name__ == "__main__":
    os.umask(0o077)
    freeze()
