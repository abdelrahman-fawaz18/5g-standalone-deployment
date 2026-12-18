"""Read only the four pinned runtime files from the existing local core benchmark image."""

import hashlib
import json
import os
from pathlib import Path
import subprocess
import tarfile
import tempfile

from tools import load_profile as profile
from tools.reference_config import private
from tools.reference_plan import DOCKER, inspect_image, local_context, require


def check_image():
    local_context()
    obj = inspect_image(profile.IMAGE)
    require(profile.IMAGE in obj["RepoDigests"] and obj["Config"]["User"] == "65532:65532"
            and obj["Config"]["Labels"]["cn5g.io/iperf3-version"] == "3.19.1-r0",
            "unexpected benchmark build")


def extract(root):
    """No container creation, installation, layer extraction or symlink following."""
    check_image()
    names = {"lib/" + profile.LOADER: profile.LOADER, "usr/lib/libcrypto.so.3": "libcrypto.so.3",
             "usr/lib/libiperf.so.0.0.0": "libiperf.so.0", "usr/bin/iperf3": "iperf3"}
    hashes = {name: value for value, name in (r.split() for r in profile.LOCK.read_text().splitlines())}
    require(hashes.keys() == profile.FILES, "load lock incomplete")
    with tempfile.TemporaryDirectory(dir=root) as temp:
        folder = Path(temp)
        with (folder / "image.tar").open("xb") as out:
            subprocess.run([*DOCKER, "image", "save", profile.IMAGE], stdout=out, timeout=45, check=True)
        with tarfile.open(folder / "image.tar") as archive:
            manifest, = json.load(archive.extractfile("manifest.json"))
            dest = folder / "runtime"
            dest.mkdir()
            for blob in manifest["Layers"]:
                with tarfile.open(fileobj=archive.extractfile(blob)) as layer:
                    for entry in layer:
                        if entry.name not in names:
                            continue
                        name = names[entry.name]
                        require(entry.isfile() and 0 < entry.size < 8*1024**2, "invalid runtime object")
                        data = layer.extractfile(entry).read()
                        require(hashlib.sha256(data).hexdigest() == hashes[name], "wrong benchmark file")
                        with (dest / name).open("xb") as out:
                            out.write(data)
                        (dest / name).chmod(0o500 if name in (profile.LOADER, "iperf3") else 0o400)
        require({p.name for p in dest.iterdir()} == profile.FILES, "missing benchmark object")
        require(not profile.BUILD.exists(), "benchmark runtime already present")
        dest.rename(profile.BUILD)


if __name__ == "__main__":
    os.umask(0o077)
    require(os.getuid() != 0, "use workstation user")
    for parent in (Path(".private"), Path(".private/build")):
        private(parent)
    profile.BUILD.parent.mkdir(exist_ok=True)
    private(profile.BUILD.parent)
    if not profile.BUILD.exists():
        extract(profile.BUILD.parent)
    else:
        check_image()
    with tempfile.TemporaryDirectory(dir=profile.BUILD.parent) as folder:
        profile.prepare(Path(folder))
    print("Pinned benchmark and private loader verified.")
