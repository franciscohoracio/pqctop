// Package capture implements optional, unprivileged, in-memory passive capture
// of TLS, SSH, and QUIC handshake metadata across macOS (BPF), Linux (AF_PACKET),
// and Windows (Npcap via dynamic wpcap.dll loading without cgo).
package capture
