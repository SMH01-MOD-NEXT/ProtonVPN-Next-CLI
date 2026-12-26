#!/usr/bin/env bash
# Builds ciadpi (ByeDPI), the local SOCKS proxy behind the ByeDPI API bypass.
#
# The pinned third_party/byedpi submodule is the revision the Android app vendors.
# Sources are compiled straight into the output, so the submodule stays clean.
# The MIT license is copied next to the binary as ciadpi.LICENSE.
#
#   scripts/byedpi.sh build <output>   # honours CC, CFLAGS, LDFLAGS; *.exe targets Windows
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SRC="$ROOT/third_party/byedpi"

if [ "${1:-}" != "build" ] || [ -z "${2:-}" ]; then
  echo "usage: $0 build <output>" >&2
  exit 2
fi
out="$2"

if [ ! -f "$SRC/main.c" ]; then
  echo "byedpi submodule is missing. Run: git submodule update --init third_party/byedpi" >&2
  exit 1
fi

sources=(packets.c main.c conev.c proxy.c desync.c mpool.c extend.c)
flags=(-D_DEFAULT_SOURCE -std=c99 -O2 -Wall -Wno-unused -Wextra -Wno-unused-parameter)

case "$out" in
  *.exe)
    if [ -z "${CC:-}" ]; then
      case "$(uname -s)" in
        MINGW* | MSYS*) CC=gcc ;;
        *) CC=x86_64-w64-mingw32-gcc ;;
      esac
    fi
    sources+=(win_service.c)
    # Static, so the executable does not need the mingw runtime DLLs.
    link=(-static -lws2_32 -lmswsock)
    ;;
  *)
    CC="${CC:-cc}"
    # Not -static: a static glibc cannot resolve host names reliably.
    flags+=(-fstack-protector-strong)
    link=(-Wl,-z,relro,-z,now)
    ;;
esac

mkdir -p "$(dirname "$out")"
# CC, CFLAGS and LDFLAGS may hold several words, so they are split on purpose.
# shellcheck disable=SC2086
$CC "${flags[@]}" ${CFLAGS:-} -I"$SRC" "${sources[@]/#/$SRC/}" ${LDFLAGS:-} "${link[@]}" -o "$out"
cp "$SRC/LICENSE" "$(dirname "$out")/ciadpi.LICENSE"
