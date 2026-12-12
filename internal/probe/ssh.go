package probe

import (
	"bufio"
	"context"
	"io"
	"net"
	"strconv"
	"time"

	"pqc-monitor/internal/handshake"
	"pqc-monitor/internal/model"
)

const (
	// MaxSSHPreBannerLines is the maximum number of pre-banner lines tolerated before "SSH-".
	MaxSSHPreBannerLines = handshake.MaxSSHPreBannerLines
	// MaxSSHLineBytes caps the length of any single banner/pre-banner line.
	MaxSSHLineBytes = handshake.MaxSSHLineBytes
	// MaxSSHPacketSize caps the SSH binary packet length per RFC 4253 / design D6.
	MaxSSHPacketSize = handshake.MaxSSHPacketSize

	clientSSHBanner = "SSH-2.0-pqc-monitor\r\n"
)

// SSHInfo holds the banner and negotiated capability lists parsed from an SSH server's KEXINIT.
type SSHInfo = handshake.SSHInfo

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
	return handshake.ParseSSH(r)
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
		Host:      host,
		Port:      port,
		Transport: model.TransportTCP,
		Protocol:  "ssh",
		ProbedAt:  time.Now().UTC(),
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
	banner, err := handshake.ReadSSHBanner(br)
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

	kex, hostKey, err := handshake.ReadKEXINIT(br)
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
