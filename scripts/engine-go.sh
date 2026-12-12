#!/usr/bin/env bash
# Builds or tests pvpn-engine inside Throne's core module.
#
# engine/throne/*.go and engine/wfp/*.go are mapped into
# third_party/Throne/core/cmd/pvpn-engine with `go -overlay`, so the engine can
# import ThroneCore/internal/... without patching the Throne submodule.
#
#   scripts/engine-go.sh build <output>   # honours GOOS / GOARCH
#   scripts/engine-go.sh test [go test flags]
#   scripts/engine-go.sh vet
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CORE="$ROOT/third_party/Throne/core"

if [ ! -f "$CORE/go.mod" ]; then
  echo "Throne submodule is missing. Run: git submodule update --init --depth 50 third_party/Throne" >&2
  exit 1
fi

# Throne's own tags (script/build_go.sh) plus gvisor for the tun stack.
TAGS="with_clash_api,with_quic,with_wireguard,with_utls,with_dhcp,with_tailscale,with_openvpn,with_openconnect,badlinkname,tfogo_checklinkname0,with_gvisor"

# go vet and test binaries chdir into the package directory, which the overlay
# alone does not create. Empty directories are invisible to git, so the
# submodule stays clean.
mkdir -p "$CORE/cmd/pvpn-engine/wfp"

OVERLAY="$(mktemp "${TMPDIR:-/tmp}/pvpn-engine-overlay.XXXXXX")"
cleanup() {
  rm -f "$OVERLAY"
  rmdir "$CORE/cmd/pvpn-engine/wfp" "$CORE/cmd/pvpn-engine" 2>/dev/null || true
}
trap cleanup EXIT
{
  printf '{"Replace":{'
  sep=""
  for f in "$ROOT"/engine/throne/*.go; do
    printf '%s"%s":"%s"' "$sep" "$CORE/cmd/pvpn-engine/$(basename "$f")" "$f"
    sep=","
  done
  for f in "$ROOT"/engine/wfp/*.go; do
    printf '%s"%s":"%s"' "$sep" "$CORE/cmd/pvpn-engine/wfp/$(basename "$f")" "$f"
  done
  printf '}}\n'
} > "$OVERLAY"

export CGO_ENABLED=0
cmd="${1:-}"
shift || true

case "$cmd" in
  build)
    out="${1:?usage: engine-go.sh build <output>}"
    case "$out" in /*) ;; *) out="$PWD/$out" ;; esac
    cd "$CORE"
    version="$(go list -m -f '{{.Version}}' github.com/sagernet/sing-box 2>/dev/null || echo unknown)"
    go build -overlay "$OVERLAY" -trimpath -buildvcs=false -tags "$TAGS" \
      -ldflags "-w -s -X 'github.com/sagernet/sing-box/constant.Version=$version' -X 'runtime.godebugDefault=multipathtcp=0,tlsdemote256ecc=0' -checklinkname=0" \
      -o "$out" ./cmd/pvpn-engine
    ;;
  test)
    cd "$CORE"
    go test -overlay "$OVERLAY" -tags "$TAGS" -ldflags "-checklinkname=0" "$@" ./cmd/pvpn-engine
    ;;
  vet)
    cd "$CORE"
    go vet -overlay "$OVERLAY" -tags "$TAGS" ./cmd/pvpn-engine
    ;;
  *)
    echo "usage: $0 build <output> | test [flags] | vet" >&2
    exit 2
    ;;
esac
