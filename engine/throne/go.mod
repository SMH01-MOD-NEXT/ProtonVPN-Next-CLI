// These files are not built in place: scripts/engine-go.sh compiles them inside
// Throne's core module (third_party/Throne/core) with `go -overlay`. This
// go.mod only keeps them out of the pvpn-engine module used by splitter/.
module pvpn-engine/throne

go 1.27
