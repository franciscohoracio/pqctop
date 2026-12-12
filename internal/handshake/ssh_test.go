package handshake

import (
	"bytes"
	"encoding/binary"
	"strings"
	"testing"

	"pqc-monitor/internal/model"
)

func buildKEXINITPacket(kexAlgs, hostKeyAlgs []string) []byte {
	var body bytes.Buffer
	body.WriteByte(sshMsgKEXINIT)
	// 16-byte random cookie (zeros for deterministic fixture).
	body.Write(make([]byte, 16))

	writeNameList := func(items []string) {
		s := strings.Join(items, ",")
		var lb [4]byte
		binary.BigEndian.PutUint32(lb[:], uint32(len(s)))
		body.Write(lb[:])
		body.WriteString(s)
	}

	writeNameList(kexAlgs)
	writeNameList(hostKeyAlgs)
	// Remaining 8 empty name-lists + first_kex_packet_follows (1) + reserved (4) per RFC 4253.
	for i := 0; i < 8; i++ {
		writeNameList(nil)
	}
	body.WriteByte(0)
	body.Write(make([]byte, 4))

	padLen := 8
	pktLen := uint32(1 + body.Len() + padLen)

	var pkt bytes.Buffer
	var lb [4]byte
	binary.BigEndian.PutUint32(lb[:], pktLen)
	pkt.Write(lb[:])
	pkt.WriteByte(byte(padLen))
	pkt.Write(body.Bytes())
	pkt.Write(make([]byte, padLen))
	return pkt.Bytes()
}

func TestParseSSHFixtures(t *testing.T) {
	tests := []struct {
		name         string
		preLines     []string
		banner       string
		kex          []string
		hostKey      []string
		wantState    model.ServerState
		wantFirstKEX string
	}{
		{
			name:         "OpenSSH 8.x (clasico)",
			banner:       "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.10",
			kex:          []string{"curve25519-sha256", "ecdh-sha2-nistp256", "diffie-hellman-group14-sha256"},
			hostKey:      []string{"rsa-sha2-512", "ssh-ed25519"},
			wantState:    model.ServerStateClasico,
			wantFirstKEX: "curve25519-sha256",
		},
		{
			name:         "OpenSSH 9.x con sntrup761 (pqc)",
			preLines:     []string{"Authorized access only.", "All activity is logged."},
			banner:       "SSH-2.0-OpenSSH_9.6p1",
			kex:          []string{"sntrup761x25519-sha512@openssh.com", "curve25519-sha256"},
			hostKey:      []string{"ssh-ed25519"},
			wantState:    model.ServerStatePQC,
			wantFirstKEX: "sntrup761x25519-sha512@openssh.com",
		},
		{
			name:         "OpenSSH 10.x con mlkem768 (pqc)",
			banner:       "SSH-2.0-OpenSSH_10.0p2",
			kex:          []string{"mlkem768x25519-sha256", "sntrup761x25519-sha512", "curve25519-sha256"},
			hostKey:      []string{"ssh-ed25519", "rsa-sha2-512"},
			wantState:    model.ServerStatePQC,
			wantFirstKEX: "mlkem768x25519-sha256",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var wire bytes.Buffer
			for _, l := range tc.preLines {
				wire.WriteString(l + "\r\n")
			}
			wire.WriteString(tc.banner + "\r\n")
			wire.Write(buildKEXINITPacket(tc.kex, tc.hostKey))

			info, err := ParseSSH(&wire)
			if err != nil {
				t.Fatalf("ParseSSH failed: %v", err)
			}
			if info.Banner != tc.banner {
				t.Errorf("Banner = %q, want %q", info.Banner, tc.banner)
			}
			if len(info.KEXAlgorithms) == 0 || info.KEXAlgorithms[0] != tc.wantFirstKEX {
				t.Errorf("KEXAlgorithms = %v, want first %q", info.KEXAlgorithms, tc.wantFirstKEX)
			}
			if len(info.HostKeyAlgorithms) != len(tc.hostKey) {
				t.Errorf("HostKeyAlgorithms = %v, want %v", info.HostKeyAlgorithms, tc.hostKey)
			}

			state, _ := model.ClassifyServer(model.ProbeResult{
				Protocol:         "ssh",
				SSHKEXAlgorithms: info.KEXAlgorithms,
			})
			if state != tc.wantState {
				t.Errorf("ClassifyServer = %q, want %q", state, tc.wantState)
			}
		})
	}
}

func TestParseSSHLimitsAndMalformed(t *testing.T) {
	t.Run("Paquete KEXINIT truncado", func(t *testing.T) {
		pkt := buildKEXINITPacket([]string{"mlkem768x25519-sha256"}, []string{"ssh-ed25519"})
		var wire bytes.Buffer
		wire.WriteString("SSH-2.0-OpenSSH_10.0\r\n")
		wire.Write(pkt[:15]) // truncated mid-packet

		if _, err := ParseSSH(&wire); err == nil {
			t.Fatalf("expected error on truncated KEXINIT packet")
		}
	})

	t.Run("Longitud excesiva (>35000 bytes)", func(t *testing.T) {
		var wire bytes.Buffer
		wire.WriteString("SSH-2.0-OpenSSH_10.0\r\n")
		var lb [4]byte
		binary.BigEndian.PutUint32(lb[:], MaxSSHPacketSize+1)
		wire.Write(lb[:])

		_, err := ParseSSH(&wire)
		if err == nil || !strings.Contains(err.Error(), "límite") {
			t.Fatalf("expected size limit error, got: %v", err)
		}
	})

	t.Run("Demasiadas líneas previas al banner (>20)", func(t *testing.T) {
		var wire bytes.Buffer
		for i := 0; i <= MaxSSHPreBannerLines; i++ {
			wire.WriteString("notice line\r\n")
		}
		wire.WriteString("SSH-2.0-OpenSSH_10.0\r\n")

		if _, err := ParseSSH(&wire); err == nil {
			t.Fatalf("expected error when pre-banner lines exceed %d", MaxSSHPreBannerLines)
		}
	})
}

func TestParseSSHEdgeCases(t *testing.T) {
	// Line exceeding MaxSSHLineBytes.
	t.Run("Línea excede MaxSSHLineBytes", func(t *testing.T) {
		longLine := strings.Repeat("A", MaxSSHLineBytes+10) + "\r\n"
		if _, err := ParseSSH(strings.NewReader(longLine)); err == nil {
			t.Fatalf("expected error for oversized banner line")
		}
	})

	// Packet too short (<2 bytes).
	t.Run("Paquete demasiado corto", func(t *testing.T) {
		var wire bytes.Buffer
		wire.WriteString("SSH-2.0-OpenSSH_10.0\r\n")
		var lb [4]byte
		binary.BigEndian.PutUint32(lb[:], 1)
		wire.Write(lb[:])
		if _, err := ParseSSH(&wire); err == nil {
			t.Fatalf("expected error for pktLen < 2")
		}
	})

	// Invalid padding (>= payload length).
	t.Run("Padding inválido", func(t *testing.T) {
		var wire bytes.Buffer
		wire.WriteString("SSH-2.0-OpenSSH_10.0\r\n")
		var lb [4]byte
		binary.BigEndian.PutUint32(lb[:], 4)
		wire.Write(lb[:])
		wire.Write([]byte{4, 20, 0, 0}) // 1+padLen (5) >= 4
		if _, err := ParseSSH(&wire); err == nil {
			t.Fatalf("expected error for invalid padding")
		}
	})

	// Payload shorter than 17 bytes (missing cookie).
	t.Run("KEXINIT sin cookie", func(t *testing.T) {
		var wire bytes.Buffer
		wire.WriteString("SSH-2.0-OpenSSH_10.0\r\n")
		var lb [4]byte
		binary.BigEndian.PutUint32(lb[:], 10)
		wire.Write(lb[:])
		wire.Write([]byte{1, sshMsgKEXINIT, 0, 0, 0, 0, 0, 0, 0, 0})
		if _, err := ParseSSH(&wire); err == nil {
			t.Fatalf("expected error for KEXINIT without cookie")
		}
	})

	// Unexpected SSH message type (not KEXINIT=20).
	t.Run("Tipo de mensaje inesperado", func(t *testing.T) {
		var wire bytes.Buffer
		wire.WriteString("SSH-2.0-OpenSSH_10.0\r\n")
		body := make([]byte, 20)
		body[0] = 5 // SSH_MSG_SERVICE_REQUEST instead of 20
		var lb [4]byte
		binary.BigEndian.PutUint32(lb[:], uint32(1+len(body)+1))
		wire.Write(lb[:])
		wire.WriteByte(1)
		wire.Write(body)
		wire.WriteByte(0)
		if _, err := ParseSSH(&wire); err == nil {
			t.Fatalf("expected error for non-KEXINIT message type")
		}
	})

	// Truncated name-list length and content + empty name-list.
	if _, _, err := readSSHNameList([]byte{0, 1}); err == nil {
		t.Errorf("expected error for truncated name-list length")
	}
	if _, _, err := readSSHNameList([]byte{0, 0, 0, 10, 'a', 'b'}); err == nil {
		t.Errorf("expected error for truncated name-list content")
	}
	if list, rest, err := readSSHNameList([]byte{0, 0, 0, 0, 0xff}); err != nil || list != nil || len(rest) != 1 {
		t.Errorf("empty name-list = (%v, %v, %v)", list, rest, err)
	}
}

func TestNegotiateKEX(t *testing.T) {
	tests := []struct {
		name   string
		client []string
		server []string
		want   string
	}{
		{
			name:   "mlkem768x25519-sha256 en primera posición",
			client: []string{"mlkem768x25519-sha256", "sntrup761x25519-sha512@openssh.com", "curve25519-sha256"},
			server: []string{"curve25519-sha256", "mlkem768x25519-sha256"},
			want:   "mlkem768x25519-sha256",
		},
		{
			name:   "primer algoritmo común sigue preferencia del cliente (RFC 4253 §7.1)",
			client: []string{"sntrup761x25519-sha512", "curve25519-sha256", "ecdh-sha2-nistp256"},
			server: []string{"ecdh-sha2-nistp256", "curve25519-sha256"},
			want:   "curve25519-sha256",
		},
		{
			name:   "sin algoritmos en común",
			client: []string{"mlkem768x25519-sha256"},
			server: []string{"diffie-hellman-group14-sha256"},
			want:   "",
		},
		{
			name:   "listas vacías",
			client: nil,
			server: []string{"curve25519-sha256"},
			want:   "",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := NegotiateKEX(tc.client, tc.server); got != tc.want {
				t.Errorf("NegotiateKEX() = %q, want %q", got, tc.want)
			}
		})
	}
}

