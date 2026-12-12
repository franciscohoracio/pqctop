package handshake

import (
	"bytes"
	"encoding/binary"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"pqc-monitor/internal/model"
)

func loadFixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatalf("read fixture %s: %v", name, err)
	}
	return b
}

func TestParseClientHelloFixtures(t *testing.T) {
	tests := []struct {
		name           string
		fixture        string
		wantVersion    uint16
		wantSNI        string
		wantECH        bool
		wantOfferedPQC bool
		wantGroups     []uint16
		wantKeyShares  []uint16
	}{
		{
			name:           "Chrome con extensiones permutadas, GREASE y ECH",
			fixture:        "clienthello_chrome.bin",
			wantVersion:    model.TLSVersion13,
			wantSNI:        "cloudflare-ech.com",
			wantECH:        true,
			wantOfferedPQC: true,
			wantGroups:     []uint16{model.CurveX25519MLKEM768, 0x001d, 0x0017, 0x0018},
			wantKeyShares:  []uint16{model.CurveX25519MLKEM768, 0x001d},
		},
		{
			name:           "Firefox con X25519MLKEM768",
			fixture:        "clienthello_firefox.bin",
			wantVersion:    model.TLSVersion13,
			wantSNI:        "mozilla.org",
			wantECH:        false,
			wantOfferedPQC: true,
			wantGroups:     []uint16{model.CurveX25519MLKEM768, 0x001d, 0x0017, 0x0018, 0x0019},
			wantKeyShares:  []uint16{model.CurveX25519MLKEM768, 0x001d, 0x0017},
		},
		{
			name:           "curl solo grupos clásicos",
			fixture:        "clienthello_curl.bin",
			wantVersion:    model.TLSVersion13,
			wantSNI:        "curl.se",
			wantECH:        false,
			wantOfferedPQC: false,
			wantGroups:     []uint16{0x001d, 0x0017, 0x0018},
			wantKeyShares:  []uint16{0x001d},
		},
		{
			name:           "Go crypto/tls QUICClient",
			fixture:        "clienthello_go.bin",
			wantVersion:    model.TLSVersion13,
			wantSNI:        "go.dev",
			wantECH:        false,
			wantOfferedPQC: true,
			wantGroups:     []uint16{model.CurveX25519MLKEM768, model.CurveSecP256r1MLKEM768, 0x001d},
			wantKeyShares:  []uint16{model.CurveX25519MLKEM768, 0x001d},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			raw := loadFixture(t, tc.fixture)
			got, err := ParseClientHello(raw)
			if err != nil {
				t.Fatalf("ParseClientHello(%s) failed: %v", tc.fixture, err)
			}
			if got.Version != tc.wantVersion {
				t.Errorf("Version = 0x%04x, want 0x%04x", got.Version, tc.wantVersion)
			}
			if got.SNI != tc.wantSNI {
				t.Errorf("SNI = %q, want %q", got.SNI, tc.wantSNI)
			}
			if got.ECH != tc.wantECH {
				t.Errorf("ECH = %v, want %v", got.ECH, tc.wantECH)
			}
			if got.ClientOfferedPQC != tc.wantOfferedPQC {
				t.Errorf("ClientOfferedPQC = %v, want %v", got.ClientOfferedPQC, tc.wantOfferedPQC)
			}
			if !slices.Equal(got.SupportedGroups, tc.wantGroups) {
				t.Errorf("SupportedGroups = %x, want %x", got.SupportedGroups, tc.wantGroups)
			}
			if !slices.Equal(got.KeyShareGroups, tc.wantKeyShares) {
				t.Errorf("KeyShareGroups = %x, want %x", got.KeyShareGroups, tc.wantKeyShares)
			}
		})
	}
}

func TestParseClientHelloSplitRecordsAndErrors(t *testing.T) {
	// Split Go raw ClientHello across two TLS records.
	rawHS := loadFixture(t, "clienthello_go.bin")
	mid := len(rawHS) / 2
	var rec bytes.Buffer
	rec.Write([]byte{0x16, 0x03, 0x01})
	_ = binary.Write(&rec, binary.BigEndian, uint16(mid))
	rec.Write(rawHS[:mid])
	rec.Write([]byte{0x16, 0x03, 0x01})
	_ = binary.Write(&rec, binary.BigEndian, uint16(len(rawHS)-mid))
	rec.Write(rawHS[mid:])

	got, err := ParseClientHello(rec.Bytes())
	if err != nil {
		t.Fatalf("ParseClientHello split records failed: %v", err)
	}
	if got.SNI != "go.dev" || !got.ClientOfferedPQC {
		t.Errorf("unexpected split record parse result: %+v", got)
	}

	// Truncated ClientHello returns error.
	if _, err := ParseClientHello(rawHS[:10]); err == nil {
		t.Errorf("expected error for truncated ClientHello")
	}
	// Wrong handshake type returns error.
	sh := loadFixture(t, "serverhello_cloudflare.bin")
	if _, err := ParseClientHello(sh); err == nil {
		t.Errorf("expected error when passing ServerHello to ParseClientHello")
	}
}

func TestParseServerHelloFixtures(t *testing.T) {
	tests := []struct {
		name        string
		fixture     string
		wantVersion uint16
		wantGroup   uint16
		wantHRR     bool
		wantCipher  uint16
	}{
		{
			name:        "Cloudflare X25519MLKEM768",
			fixture:     "serverhello_cloudflare.bin",
			wantVersion: model.TLSVersion13,
			wantGroup:   model.CurveX25519MLKEM768,
			wantHRR:     false,
			wantCipher:  0x1301,
		},
		{
			name:        "Servidor solo X25519",
			fixture:     "serverhello_x25519.bin",
			wantVersion: model.TLSVersion13,
			wantGroup:   0x001d,
			wantHRR:     false,
			wantCipher:  0x1301,
		},
		{
			name:        "HelloRetryRequest pidiendo X25519MLKEM768",
			fixture:     "serverhello_hrr.bin",
			wantVersion: model.TLSVersion13,
			wantGroup:   model.CurveX25519MLKEM768,
			wantHRR:     true,
			wantCipher:  0x1301,
		},
		{
			name:        "TLS 1.2 sin supported_versions",
			fixture:     "serverhello_tls12.bin",
			wantVersion: model.TLSVersion12,
			wantGroup:   0,
			wantHRR:     false,
			wantCipher:  0xc02f,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			raw := loadFixture(t, tc.fixture)
			got, err := ParseServerHello(raw)
			if err != nil {
				t.Fatalf("ParseServerHello(%s) failed: %v", tc.fixture, err)
			}
			if got.Version != tc.wantVersion {
				t.Errorf("Version = 0x%04x, want 0x%04x", got.Version, tc.wantVersion)
			}
			if got.SelectedGroup != tc.wantGroup {
				t.Errorf("SelectedGroup = 0x%04x, want 0x%04x", got.SelectedGroup, tc.wantGroup)
			}
			if got.IsHelloRetryRequest != tc.wantHRR {
				t.Errorf("IsHelloRetryRequest = %v, want %v", got.IsHelloRetryRequest, tc.wantHRR)
			}
			if got.CipherSuite != tc.wantCipher {
				t.Errorf("CipherSuite = 0x%04x, want 0x%04x", got.CipherSuite, tc.wantCipher)
			}
		})
	}
}
