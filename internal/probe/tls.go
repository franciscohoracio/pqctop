package probe

import (
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"pqc-monitor/internal/model"
)

// DefaultTimeout is the maximum duration for a single TLS or SSH probe.
const DefaultTimeout = 3 * time.Second

// hybridFirstCurves puts post-quantum hybrid groups first so the server's choice reveals PQC support.
var hybridFirstCurves = []tls.CurveID{
	tls.X25519MLKEM768,
	tls.SecP256r1MLKEM768,
	tls.SecP384r1MLKEM1024,
	tls.X25519,
	tls.CurveP256,
	tls.CurveP384,
	tls.CurveP521,
}

type tlsOptions struct {
	timeout time.Duration
	rootCAs *x509.CertPool
}

// TLSOption configures ProbeTLS.
type TLSOption func(*tlsOptions)

// WithTLSTimeout overrides the default 3s timeout for a TLS probe.
func WithTLSTimeout(d time.Duration) TLSOption {
	return func(o *tlsOptions) {
		if d > 0 {
			o.timeout = d
		}
	}
}

// WithTLSRootCAs overrides the system root CAs used for separate certificate verification.
func WithTLSRootCAs(pool *x509.CertPool) TLSOption {
	return func(o *tlsOptions) {
		o.rootCAs = pool
	}
}

// ProbeTLS performs a single TLS handshake offering hybrid PQC curves first, records
// version/cipher/CurveID/leaf certificate details, and verifies the certificate separately.
func ProbeTLS(ctx context.Context, host string, port uint16, sni string, opts ...TLSOption) model.ProbeResult {
	cfg := tlsOptions{
		timeout: DefaultTimeout,
	}
	for _, opt := range opts {
		opt(&cfg)
	}

	cleanSNI := sanitizeSNI(sni)
	now := time.Now().UTC()

	res := model.ProbeResult{
		Host:      host,
		Port:      port,
		Transport: model.TransportTCP,
		Protocol:  "tls",
		SNI:       cleanSNI,
		ProbedAt:  now,
	}

	probeCtx, cancel := withDefaultTimeout(ctx, cfg.timeout)
	defer cancel()

	addr := net.JoinHostPort(host, strconv.Itoa(int(port)))
	dialer := &net.Dialer{Timeout: cfg.timeout}
	rawConn, err := dialer.DialContext(probeCtx, "tcp", addr)
	if err != nil {
		res.Error = formatProbeError(err)
		res.ServerState, res.Reason = model.ClassifyServer(res)
		return res
	}
	defer rawConn.Close()

	if dl, ok := probeCtx.Deadline(); ok {
		_ = rawConn.SetDeadline(dl)
	}

	tlsCfg := &tls.Config{
		InsecureSkipVerify: true, // Verified separately via x509.Certificate.Verify (design D5).
		ServerName:         cleanSNI,
		MinVersion:         tls.VersionTLS10,
		CurvePreferences:   hybridFirstCurves,
	}

	tlsConn := tls.Client(rawConn, tlsCfg)
	if err := tlsConn.HandshakeContext(probeCtx); err != nil {
		errMsg := formatProbeError(err)
		res.Error = errMsg
		if cleanSNI == "" && !isTimeoutError(err) {
			res.SNIRequired = true
			res.Reason = fmt.Sprintf("el servidor rechazó el sondeo sin SNI (%s)", errMsg)
		}
		res.ServerState, res.Reason = model.ClassifyServer(res)
		return res
	}

	cs := tlsConn.ConnectionState()
	res.TLSVersion = cs.Version
	res.TLSVersionName = tls.VersionName(cs.Version)
	res.CipherSuite = tls.CipherSuiteName(cs.CipherSuite)
	res.CurveID = uint16(cs.CurveID)
	res.CurveName = formatCurveName(cs.CurveID)

	if len(cs.PeerCertificates) > 0 {
		verifyName := cleanSNI
		if verifyName == "" {
			verifyName = host
		}
		res.Certificate = extractCertInfo(cs.PeerCertificates, verifyName, cfg.rootCAs)
	}

	res.ServerState, res.Reason = model.ClassifyServer(res)
	return res
}

// CertHostname extracts the first SAN DNS name (or CN as fallback) from a leaf certificate.
func CertHostname(cert *model.CertInfo) (string, bool) {
	if cert == nil {
		return "", false
	}
	for _, dns := range cert.DNSNames {
		if h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(dns), ".")); h != "" {
			return h, true
		}
	}
	if cn := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(cert.Subject), ".")); cn != "" && !strings.Contains(cn, "=") {
		return cn, true
	}
	return "", false
}

func extractCertInfo(chain []*x509.Certificate, verifyName string, rootCAs *x509.CertPool) *model.CertInfo {
	leaf := chain[0]
	keyAlg, keySize := publicKeyInfo(leaf)

	issuer := leaf.Issuer.CommonName
	if issuer == "" {
		issuer = leaf.Issuer.String()
	}
	subject := leaf.Subject.CommonName
	if subject == "" {
		subject = leaf.Subject.String()
	}

	var dnsNames []string
	if len(leaf.DNSNames) > 0 {
		dnsNames = append([]string(nil), leaf.DNSNames...)
	}

	sum := sha256.Sum256(leaf.Raw)
	info := &model.CertInfo{
		KeyAlgorithm:       keyAlg,
		KeySize:            keySize,
		SignatureAlgorithm: leaf.SignatureAlgorithm.String(),
		Issuer:             issuer,
		Subject:            subject,
		DNSNames:           dnsNames,
		NotAfter:           leaf.NotAfter.UTC(),
		SHA256:             hex.EncodeToString(sum[:]),
	}

	intermediates := x509.NewCertPool()
	for _, cert := range chain[1:] {
		intermediates.AddCert(cert)
	}

	verifyOpts := x509.VerifyOptions{
		Intermediates: intermediates,
		Roots:         rootCAs,
		DNSName:       verifyName,
	}
	if _, err := leaf.Verify(verifyOpts); err != nil {
		info.Valid = false
		info.VerifyError = err.Error()
	} else {
		info.Valid = true
	}

	return info
}

func publicKeyInfo(cert *x509.Certificate) (string, int) {
	switch pub := cert.PublicKey.(type) {
	case *rsa.PublicKey:
		return "RSA", pub.N.BitLen()
	case *ecdsa.PublicKey:
		return "ECDSA", pub.Curve.Params().BitSize
	case ed25519.PublicKey:
		return "Ed25519", 256
	case *ecdh.PublicKey:
		return "ECDH", len(pub.Bytes()) * 8
	default:
		return cert.PublicKeyAlgorithm.String(), 0
	}
}

func formatCurveName(id tls.CurveID) string {
	if id == 0 {
		return ""
	}
	if name, ok := model.PQCTLSCurveName(uint16(id)); ok {
		return name
	}
	return id.String()
}

func sanitizeSNI(sni string) string {
	s := strings.TrimSpace(sni)
	if s == "" {
		return ""
	}
	// RFC 6066 prohibits literal IP addresses in SNI.
	if _, err := netip.ParseAddr(s); err == nil {
		return ""
	}
	return s
}

func withDefaultTimeout(ctx context.Context, d time.Duration) (context.Context, context.CancelFunc) {
	if _, hasDeadline := ctx.Deadline(); hasDeadline {
		return context.WithCancel(ctx)
	}
	return context.WithTimeout(ctx, d)
}

func isTimeoutError(err error) bool {
	if errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

func formatProbeError(err error) string {
	if isTimeoutError(err) {
		return "error: timeout"
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		return fmt.Sprintf("no se pudo resolver el nombre %q: %v", dnsErr.Name, dnsErr.Err)
	}
	return err.Error()
}
