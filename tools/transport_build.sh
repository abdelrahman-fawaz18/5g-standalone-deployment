#!/bin/bash
# Build only the two single-namespace routers and their local CLI. No host installation.
set -euo pipefail
umask 077
cd -- "$(dirname -- "$0")/.."
test "$EUID" -ne 0
export PATH=/usr/bin:/bin LC_ALL=C SOURCE_DATE_EPOCH=1704067200
base="$PWD/.private/build/transport"
for dir in .private .private/build "$base" "$base/source" "$base/deps"; do
  test -d "$dir" && test ! -L "$dir" && test -O "$dir" && test "$(stat -c %a "$dir")" = 700
done
root="$base/limited"
mkdir "$root"
mkdir "$root/prefix" "$root/runtime"
while read -r digest name; do
  [[ "$name" =~ ^[A-Za-z0-9.%_+-]+$ ]]
  case "$name" in
    *.deb) input="$base/deps/$name" ;;
    *.dsc|*.tar.xz) input="$base/source/$name" ;;
    *) exit 1 ;;
  esac
  test -f "$input" && test ! -L "$input"
  cp "$input" "$root/$name"
  echo "$digest  $root/$name" | sha256sum -c -
done < locks/transport-build.sha256

cd "$root"
for file in *.deb; do dpkg-deb --extract "$file" prefix; done
# The three source files above are digest-pinned from Ubuntu's signed Sources index.
dpkg-source --no-check -x frr_*.dsc frr
prefix="$root/prefix/usr"
lib="$prefix/lib/x86_64-linux-gnu"
for f in libcap.so.2 libjson-c.so.5 libelf.so.1 libreadline.so.8 libtinfo.so.6; do
  ln -s "/usr/lib/x86_64-linux-gnu/$f" "$lib/$f"
done
cd frr
# No VRF namespace management or low TCP ports. Keep libcap privilege lowering.
python3 -I - <<'PY'
from pathlib import Path
for name, old, new in (
    ("zebra/main.c", "{ZCAP_NET_ADMIN, ZCAP_SYS_ADMIN,", "{ZCAP_NET_ADMIN,"),
    ("ospfd/ospf_main.c", "{ZCAP_NET_RAW, ZCAP_BIND, ZCAP_NET_ADMIN,\n\t\t\t\t  ZCAP_SYS_ADMIN};",
     "{ZCAP_NET_RAW, ZCAP_NET_ADMIN};"),
):
    source = Path(name)
    text = source.read_text()
    if text.count(old) != 1:
        raise ValueError("unexpected FRR privilege declaration")
    source.write_text(text.replace(old, new))
PY
export PATH="$prefix/bin:$PATH" LD_LIBRARY_PATH="$lib" BISON_PKGDATADIR="$prefix/share/bison"
export PKG_CONFIG_PATH="$lib/pkgconfig" LIBYANG_CFLAGS="-I$prefix/include" LIBYANG_LIBS="-L$lib -lyang"
export CPPFLAGS="-I$prefix/include -I$prefix/include/x86_64-linux-gnu"
export CFLAGS="-O2 -g0 -ffile-prefix-map=$root=/build/transport" LDFLAGS="-L$lib"
./bootstrap.sh
./configure --prefix=/usr --sysconfdir=/etc/frr --localstatedir=/run --enable-user=root \
  --enable-group=root --enable-vty-group=root --disable-doc --disable-nhrpd \
  --disable-bgp-bmp --disable-rpki --disable-snmp --disable-static --disable-zeromq
grep -qx '#define HAVE_LCAPS 1' config.h
make -j4 zebra/zebra ospfd/ospfd vtysh/vtysh
cp zebra/.libs/zebra ospfd/.libs/ospfd vtysh/.libs/vtysh lib/.libs/libfrr.so.0 "$lib/libyang.so.2" "$root/runtime/"
cd "$root/runtime"
for f in ld-linux-x86-64.so.2 libc.so.6 libcap.so.2 libcrypt.so.1 libjson-c.so.5 libpcre2-8.so.0 \
         libreadline.so.8 libtinfo.so.6; do
  cp "/usr/lib/x86_64-linux-gnu/$f" .
done
sha256sum * > "$root/runtime.sha256"
