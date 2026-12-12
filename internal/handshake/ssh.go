package handshake

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"strings"
)

const (
	// MaxSSHPreBannerLines is the maximum number of pre-banner lines tolerated before "SSH-".
	MaxSSHPreBannerLines = 20
	// MaxSSHLineBytes caps the length of any single banner/pre-banner line.
	MaxSSHLineBytes = 1024
	// MaxSSHPacketSize caps the SSH binary packet length per RFC 4253 / design D6.
	MaxSSHPacketSize = 35000

	sshMsgKEXINIT = 20
)

// SSHInfo holds the banner and negotiated capability lists parsed from an SSH KEXINIT.
type SSHInfo struct {
	Banner            string
	KEXAlgorithms     []string
	HostKeyAlgorithms []string
}

// ParseSSH parses an SSH banner (with up to 20 pre-banner lines) followed by an
// unencrypted SSH_MSG_KEXINIT binary packet (capped at 35000 bytes).
func ParseSSH(r io.Reader) (*SSHInfo, error) {
	br := bufio.NewReaderSize(r, 4096)
	banner, err := ReadSSHBanner(br)
	if err != nil {
		return nil, err
	}
	kex, hostKey, err := ReadKEXINIT(br)
	if err != nil {
		return nil, err
	}
	return &SSHInfo{
		Banner:            banner,
		KEXAlgorithms:     kex,
		HostKeyAlgorithms: hostKey,
	}, nil
}

// ParseKEXINIT parses an SSH banner and KEXINIT from an in-memory byte slice.
func ParseKEXINIT(data []byte) (*SSHInfo, error) {
	return ParseSSH(bytes.NewReader(data))
}

// ReadSSHBanner reads an SSH protocol identification banner, skipping up to
// MaxSSHPreBannerLines pre-banner lines.
func ReadSSHBanner(br *bufio.Reader) (string, error) {
	preLines := 0
	for {
		line, err := readLineBounded(br, MaxSSHLineBytes)
		if err != nil {
			return "", fmt.Errorf("leyendo banner SSH: %w", err)
		}
		trimmed := strings.TrimRight(line, "\r\n")
		if strings.HasPrefix(trimmed, "SSH-") {
			return trimmed, nil
		}
		preLines++
		if preLines > MaxSSHPreBannerLines {
			return "", fmt.Errorf("demasiadas líneas previas al banner SSH (>%d)", MaxSSHPreBannerLines)
		}
	}
}

func readLineBounded(br *bufio.Reader, maxBytes int) (string, error) {
	var buf []byte
	for len(buf) < maxBytes {
		b, err := br.ReadByte()
		if err != nil {
			return "", err
		}
		buf = append(buf, b)
		if b == '\n' {
			return string(buf), nil
		}
	}
	return "", fmt.Errorf("línea SSH excede el máximo de %d bytes", maxBytes)
}

// ReadKEXINIT reads an unencrypted SSH_MSG_KEXINIT binary packet and returns its
// kex_algorithms and server_host_key_algorithms name-lists.
func ReadKEXINIT(br *bufio.Reader) (kex []string, hostKey []string, err error) {
	var lenBuf [4]byte
	if _, err := io.ReadFull(br, lenBuf[:]); err != nil {
		return nil, nil, fmt.Errorf("leyendo longitud de paquete SSH: %w", err)
	}
	pktLen := binary.BigEndian.Uint32(lenBuf[:])
	if pktLen < 2 {
		return nil, nil, fmt.Errorf("paquete SSH demasiado corto (%d bytes)", pktLen)
	}
	if pktLen > MaxSSHPacketSize {
		return nil, nil, fmt.Errorf("paquete SSH excede el límite de %d bytes (%d)", MaxSSHPacketSize, pktLen)
	}

	payload := make([]byte, pktLen)
	if _, err := io.ReadFull(br, payload); err != nil {
		return nil, nil, fmt.Errorf("paquete KEXINIT truncado: %w", err)
	}

	return parseKEXINITPayload(payload)
}

func parseKEXINITPayload(payload []byte) (kex []string, hostKey []string, err error) {
	if len(payload) < 2 {
		return nil, nil, errors.New("paquete SSH demasiado corto")
	}
	padLen := int(payload[0])
	if 1+padLen >= len(payload) {
		return nil, nil, errors.New("padding inválido en paquete SSH")
	}
	msg := payload[1 : len(payload)-padLen]
	// Minimum KEXINIT payload: 1 byte message type + 16 bytes cookie.
	if len(msg) < 17 {
		return nil, nil, errors.New("paquete KEXINIT truncado (sin cookie)")
	}
	if msg[0] != sshMsgKEXINIT {
		return nil, nil, fmt.Errorf("mensaje SSH inesperado %d (se esperaba KEXINIT=%d)", msg[0], sshMsgKEXINIT)
	}

	rest := msg[17:]
	kex, rest, err = readSSHNameList(rest)
	if err != nil {
		return nil, nil, fmt.Errorf("leyendo kex_algorithms: %w", err)
	}
	hostKey, _, err = readSSHNameList(rest)
	if err != nil {
		return nil, nil, fmt.Errorf("leyendo server_host_key_algorithms: %w", err)
	}
	return kex, hostKey, nil
}

func readSSHNameList(data []byte) ([]string, []byte, error) {
	if len(data) < 4 {
		return nil, nil, errors.New("name-list truncada (longitud)")
	}
	n := binary.BigEndian.Uint32(data[:4])
	data = data[4:]
	if uint64(n) > uint64(len(data)) {
		return nil, nil, errors.New("name-list truncada (contenido)")
	}
	raw := string(data[:n])
	rest := data[n:]
	if raw == "" {
		return nil, rest, nil
	}
	return strings.Split(raw, ","), rest, nil
}

// NegotiateKEX selects the SSH key exchange algorithm according to RFC 4253 §7.1:
// the first algorithm in clientKEX that also appears in serverKEX.
// Returns an empty string if there is no algorithm in common.
func NegotiateKEX(clientKEX, serverKEX []string) string {
	if len(clientKEX) == 0 || len(serverKEX) == 0 {
		return ""
	}
	serverSet := make(map[string]struct{}, len(serverKEX))
	for _, alg := range serverKEX {
		if alg != "" {
			serverSet[alg] = struct{}{}
		}
	}
	for _, alg := range clientKEX {
		if _, ok := serverSet[alg]; ok {
			return alg
		}
	}
	return ""
}

