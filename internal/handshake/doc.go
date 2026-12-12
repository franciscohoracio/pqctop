// Package handshake implements pure, allocation-bounded parsers for TLS
// ClientHello/ServerHello, SSH banners and KEXINIT messages, and QUIC v1
// Initial packets. It performs no I/O and is shared by active probing and
// passive capture.
package handshake
