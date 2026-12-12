package handshake

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func seedFromFixture(f *testing.F, names ...string) {
	f.Helper()
	for _, name := range names {
		if b, err := os.ReadFile(filepath.Join("testdata", name)); err == nil {
			f.Add(b)
		}
	}
}

func FuzzParseClientHello(f *testing.F) {
	seedFromFixture(f,
		"clienthello_chrome.bin",
		"clienthello_firefox.bin",
		"clienthello_curl.bin",
		"clienthello_go.bin",
	)
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = ParseClientHello(data)
	})
}

func FuzzParseServerHello(f *testing.F) {
	seedFromFixture(f,
		"serverhello_cloudflare.bin",
		"serverhello_x25519.bin",
		"serverhello_hrr.bin",
		"serverhello_tls12.bin",
	)
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = ParseServerHello(data)
	})
}

func FuzzParseKEXINIT(f *testing.F) {
	var wire bytes.Buffer
	wire.WriteString("SSH-2.0-OpenSSH_10.0p2\r\n")
	wire.Write(buildKEXINITPacket(
		[]string{"mlkem768x25519-sha256", "curve25519-sha256"},
		[]string{"ssh-ed25519"},
	))
	f.Add(wire.Bytes())
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = ParseKEXINIT(data)
	})
}

func FuzzDecryptQUICInitial(f *testing.F) {
	seedFromFixture(f,
		"quic_rfc9001_client_initial.bin",
		"quic_rfc9001_server_initial.bin",
	)
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = ParseQUICLongHeader(data)
		_, _ = DecryptQUICInitial(data, nil, false)
		_, _ = DecryptQUICInitial(data, []byte{0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08}, true)
		_, _ = ParseQUICRetry(data, []byte{0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08})
		_, _, _ = ParseQUICVersionNegotiation(data)
	})
}

func FuzzParseQUICInitialFrames(f *testing.F) {
	f.Add([]byte{0x00, 0x01, 0x02, 0x01, 0x00, 0x00, 0x00, 0x06, 0x00, 0x04, 0x01, 0x02, 0x03, 0x04})
	f.Fuzz(func(t *testing.T, data []byte) {
		frames, _ := ParseQUICInitialFrames(data)
		asm := NewCryptoAssembler(MaxCryptoAssemblerBytes)
		for _, fr := range frames {
			_ = asm.Add(fr.Offset, fr.Data)
		}
		_ = asm.Contiguous()
	})
}
