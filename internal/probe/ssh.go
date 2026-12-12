package probe

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"time"

	"pqc-monitor/internal/model"
)

const (
	// MaxSSHPreBannerLines is the maximum number of pre-banner lines tolerated before "SSH-".
	MaxSSHPreBannerLines = 20
	// MaxSSHLineBytes caps the length of any single banner/pre-banner line.
	MaxSSHLineBytes = 1024
	// MaxSSHPacketSize caps the SSH binary packet length per RFC 4253 / design D6.
	MaxSSHPacketSize = 35000

	sshMsgKEXINIT   = 20
	clientSSHBanner = "SSH-2.0-pqc-monitor\r\n"
)

// SSHInfo holds the banner and negotiated capability lists parsed from an SSH server's KEXINIT.
type SSHInfo struct {
	Banner            string
	KEXAlgorithms     []string
	HostKeyAlgorithms []string
}

type sshOptions struct {
	timeout time.Duration
}

// SSHOption configures ProbeSSH.
type SSHOption func(*sshOptions)

// WithSSHTimeout overrides the default 3s timeout for an SSH probe.
func WithSSHTimeout(d time.Duration) SSHOption {
	return func(o *sshOptions) {
		if d > 0 {
			o.timeout = d
		}
	}
}

// ParseSSH parses an SSH server banner (with up to 20 pre-banner lines) followed by an
// unencrypted SSH_MSG_KEXINIT binary packet (capped at 35000 bytes).
func ParseSSH(r io.Reader) (*SSHInfo, error) {
	br := bufio.NewReaderSize(r, 4096)
	banner, err := readSSHBanner(br)
	if err != nil {
		return nil, err
	}
	kex, hostKey, err := readSSHKEXINIT(br)
	if err != nil {
		return nil, err
	}
	return &SSHInfo{
		Banner:            banner,
		KEXAlgorithms:     kex,
		HostKeyAlgorithms: hostKey,
	}, nil
}

// ProbeSSH connects to an SSH server, exchanges banners, reads KEXINIT, and closes
// immediately without performing key exchange or authentication.
func ProbeSSH(ctx context.Context, host string, port uint16, opts ...SSHOption) model.ProbeResult {
	cfg := sshOptions{
		timeout: DefaultTimeout,
	}
	for _, opt := range opts {
		opt(&cfg)
	}

	res := model.ProbeResult{
		Host:     host,
		Port:     port,
		Protocol: "ssh",
		ProbedAt: time.Now().UTC(),
	}

	probeCtx, cancel := withDefaultTimeout(ctx, cfg.timeout)
	defer cancel()

	addr := net.JoinHostPort(host, strconv.Itoa(int(port)))
	dialer := &net.Dialer{Timeout: cfg.timeout}
	conn, err := dialer.DialContext(probeCtx, "tcp", addr)
	if err != nil {
		res.Error = formatProbeError(err)
		res.ServerState, res.Reason = model.ClassifyServer(res)
		return res
	}
	defer conn.Close()

	if dl, ok := probeCtx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}

	br := bufio.NewReaderSize(conn, 4096)
	banner, err := readSSHBanner(br)
	if err != nil {
		res.Error = formatProbeError(err)
		res.ServerState, res.Reason = model.ClassifyServer(res)
		return res
	}
	res.SSHBanner = banner

	if _, err := io.WriteString(conn, clientSSHBanner); err != nil {
		res.Error = formatProbeError(err)
		res.ServerState, res.Reason = model.ClassifyServer(res)
		return res
	}

	kex, hostKey, err := readSSHKEXINIT(br)
	if err != nil {
		res.Error = formatProbeError(err)
		res.ServerState, res.Reason = model.ClassifyServer(res)
		return res
	}

	res.SSHKEXAlgorithms = kex
	res.SSHHostKeyAlgorithms = hostKey
	res.ServerState, res.Reason = model.ClassifyServer(res)
	return res
}

func readSSHBanner(br *bufio.Reader) (string, error) {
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

func readSSHKEXINIT(br *bufio.Reader) (kex []string, hostKey []string, err error) {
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
