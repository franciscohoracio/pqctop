package probe

import (
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"pqc-monitor/internal/model"
	"pqc-monitor/internal/names"
)

func startCustomTLSServer(t *testing.T, cfg *tls.Config) (host string, port uint16, closeFn func()) {
	t.Helper()
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	srv.TLS = cfg
	srv.StartTLS()

	h, pStr, err := net.SplitHostPort(srv.Listener.Addr().String())
	if err != nil {
		srv.Close()
		t.Fatalf("SplitHostPort failed: %v", err)
	}
	p, err := strconv.Atoi(pStr)
	if err != nil {
		srv.Close()
		t.Fatalf("parse port failed: %v", err)
	}
	return h, uint16(p), srv.Close
}

func makeSelfSignedCert(t *testing.T, dnsNames []string, cn string) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey failed: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     dnsNames,
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("CreateCertificate failed: %v", err)
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("ParseCertificate failed: %v", err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(parsed)

	return tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  priv,
		Leaf:        parsed,
	}, pool
}

func TestProbeTLSVariants(t *testing.T) {
	cert, trustedPool := makeSelfSignedCert(t, []string{"test.example.local"}, "test.example.local")
	emptyPool := x509.NewCertPool()

	t.Run("TLS 1.3 solo X25519 (clasico)", func(t *testing.T) {
		host, port, stop := startCustomTLSServer(t, &tls.Config{
			Certificates:     []tls.Certificate{cert},
			MinVersion:       tls.VersionTLS13,
			MaxVersion:       tls.VersionTLS13,
			CurvePreferences: []tls.CurveID{tls.X25519},
		})
		defer stop()

		res := ProbeTLS(context.Background(), host, port, "test.example.local", WithTLSRootCAs(trustedPool))
		if res.Error != "" {
			t.Fatalf("unexpected error: %s", res.Error)
		}
		if res.TLSVersion != tls.VersionTLS13 {
			t.Errorf("TLSVersion = %#x, want TLS 1.3", res.TLSVersion)
		}
		if res.CurveID != uint16(tls.X25519) {
			t.Errorf("CurveID = %#x, want X25519 (%#x)", res.CurveID, uint16(tls.X25519))
		}
		if res.ServerState != model.ServerStateClasico {
			t.Errorf("ServerState = %q, want %q", res.ServerState, model.ServerStateClasico)
		}
		if res.Certificate == nil || !res.Certificate.Valid {
			t.Errorf("expected valid certificate with trusted pool, got %+v", res.Certificate)
		}
		if res.Certificate.KeyAlgorithm != "ECDSA" || res.Certificate.KeySize != 256 {
			t.Errorf("unexpected cert key info: %+v", res.Certificate)
		}
	})

	t.Run("TLS 1.3 X25519MLKEM768 (pqc)", func(t *testing.T) {
		host, port, stop := startCustomTLSServer(t, &tls.Config{
			Certificates:     []tls.Certificate{cert},
			MinVersion:       tls.VersionTLS13,
			MaxVersion:       tls.VersionTLS13,
			CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
		})
		defer stop()

		res := ProbeTLS(context.Background(), host, port, "test.example.local", WithTLSRootCAs(trustedPool))
		if res.Error != "" {
			t.Fatalf("unexpected error: %s", res.Error)
		}
		if res.CurveID != uint16(tls.X25519MLKEM768) {
			t.Errorf("CurveID = %#x, want X25519MLKEM768 (%#x)", res.CurveID, uint16(tls.X25519MLKEM768))
		}
		if res.CurveName != "X25519MLKEM768" {
			t.Errorf("CurveName = %q, want X25519MLKEM768", res.CurveName)
		}
		if res.ServerState != model.ServerStatePQC {
			t.Errorf("ServerState = %q, want %q", res.ServerState, model.ServerStatePQC)
		}
	})

	t.Run("Solo TLS 1.2 (legacy)", func(t *testing.T) {
		host, port, stop := startCustomTLSServer(t, &tls.Config{
			Certificates: []tls.Certificate{cert},
			MinVersion:   tls.VersionTLS12,
			MaxVersion:   tls.VersionTLS12,
		})
		defer stop()

		res := ProbeTLS(context.Background(), host, port, "test.example.local", WithTLSRootCAs(trustedPool))
		if res.Error != "" {
			t.Fatalf("unexpected error: %s", res.Error)
		}
		if res.TLSVersion != tls.VersionTLS12 {
			t.Errorf("TLSVersion = %#x, want TLS 1.2", res.TLSVersion)
		}
		if res.CipherSuite == "" {
			t.Errorf("expected non-empty CipherSuite for TLS 1.2")
		}
		if res.ServerState != model.ServerStateLegacy {
			t.Errorf("ServerState = %q, want %q", res.ServerState, model.ServerStateLegacy)
		}
	})

	t.Run("Certificado autofirmado no confiable completa el sondeo", func(t *testing.T) {
		host, port, stop := startCustomTLSServer(t, &tls.Config{
			Certificates:     []tls.Certificate{cert},
			MinVersion:       tls.VersionTLS13,
			CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
		})
		defer stop()

		// Use empty root pool so the self-signed cert fails x509 verification.
		res := ProbeTLS(context.Background(), host, port, "test.example.local", WithTLSRootCAs(emptyPool))
		if res.Error != "" {
			t.Fatalf("probe should not abort on untrusted cert, got error: %s", res.Error)
		}
		if res.ServerState != model.ServerStatePQC {
			t.Errorf("ServerState = %q, want %q", res.ServerState, model.ServerStatePQC)
		}
		if res.Certificate == nil {
			t.Fatalf("expected Certificate info")
		}
		if res.Certificate.Valid {
			t.Errorf("expected self-signed cert to be marked Valid=false")
		}
		if res.Certificate.VerifyError == "" {
			t.Errorf("expected non-empty VerifyError for untrusted cert")
		}
	})
}

func TestProbeTLSCertHostnameAndSNIRequired(t *testing.T) {
	cert, _ := makeSelfSignedCert(t, []string{"cdn.example.net", "*.cdn.example.net"}, "cdn.example.net")

	t.Run("Nombre desde certificado SAN cuando no hay SNI", func(t *testing.T) {
		host, port, stop := startCustomTLSServer(t, &tls.Config{
			Certificates:     []tls.Certificate{cert},
			MinVersion:       tls.VersionTLS13,
			CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
		})
		defer stop()

		res := ProbeTLS(context.Background(), host, port, "")
		if res.Error != "" {
			t.Fatalf("unexpected error: %s", res.Error)
		}
		h, ok := CertHostname(res.Certificate)
		if !ok || h != "cdn.example.net" {
			t.Fatalf("CertHostname() = (%q, %v), want (%q, true)", h, ok, "cdn.example.net")
		}
		resolved := names.FromCertificate(res.Certificate)
		if resolved.Hostname != "cdn.example.net" || resolved.Source != model.NameSourceCertificado || resolved.Confidence != model.NameConfidenceAproximada {
			t.Fatalf("names.FromCertificate() = %+v", resolved)
		}
	})

	t.Run("Rechazo sin SNI produce desconocido con motivo", func(t *testing.T) {
		ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
			MinVersion: tls.VersionTLS13,
			GetConfigForClient: func(chi *tls.ClientHelloInfo) (*tls.Config, error) {
				if chi.ServerName == "" {
					return nil, errors.New("SNI required")
				}
				return &tls.Config{Certificates: []tls.Certificate{cert}}, nil
			},
		})
		if err != nil {
			t.Fatalf("tls.Listen failed: %v", err)
		}
		defer ln.Close()
		go func() {
			for {
				conn, err := ln.Accept()
				if err != nil {
					return
				}
				go func(c net.Conn) {
					defer c.Close()
					_ = c.(*tls.Conn).Handshake()
				}(conn)
			}
		}()

		h, pStr, err := net.SplitHostPort(ln.Addr().String())
		if err != nil {
			t.Fatalf("SplitHostPort failed: %v", err)
		}
		p, _ := strconv.Atoi(pStr)

		res := ProbeTLS(context.Background(), h, uint16(p), "")
		if res.ServerState != model.ServerStateDesconocido {
			t.Errorf("ServerState = %q, want %q", res.ServerState, model.ServerStateDesconocido)
		}
		if !res.SNIRequired {
			t.Errorf("expected SNIRequired = true")
		}
		if !strings.Contains(res.Reason, "sin SNI") {
			t.Errorf("Reason = %q, expected mention of 'sin SNI'", res.Reason)
		}
	})
}

func TestTLSHelpersAndEdgeCases(t *testing.T) {
	// CertHostname edge cases.
	if _, ok := CertHostname(nil); ok {
		t.Errorf("CertHostname(nil) should be false")
	}
	if h, ok := CertHostname(&model.CertInfo{Subject: "host.example.com."}); !ok || h != "host.example.com" {
		t.Errorf("CertHostname CN fallback = (%q, %v)", h, ok)
	}
	if _, ok := CertHostname(&model.CertInfo{Subject: "CN=foo,O=Bar"}); ok {
		t.Errorf("CertHostname DN should be false")
	}

	// publicKeyInfo across RSA, ECDSA, Ed25519, ECDH, and unknown.
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	if alg, bits := publicKeyInfo(&x509.Certificate{PublicKey: &rsaKey.PublicKey}); alg != "RSA" || bits != 2048 {
		t.Errorf("RSA publicKeyInfo = (%q, %d)", alg, bits)
	}
	edPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if alg, bits := publicKeyInfo(&x509.Certificate{PublicKey: edPub}); alg != "Ed25519" || bits != 256 {
		t.Errorf("Ed25519 publicKeyInfo = (%q, %d)", alg, bits)
	}
	ecdhKey, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if alg, bits := publicKeyInfo(&x509.Certificate{PublicKey: ecdhKey.PublicKey()}); alg != "ECDH" || bits != 256 {
		t.Errorf("ECDH publicKeyInfo = (%q, %d)", alg, bits)
	}
	if alg, bits := publicKeyInfo(&x509.Certificate{PublicKeyAlgorithm: x509.UnknownPublicKeyAlgorithm}); bits != 0 || alg == "" {
		t.Errorf("unknown publicKeyInfo = (%q, %d)", alg, bits)
	}

	// formatCurveName, sanitizeSNI, withDefaultTimeout, formatProbeError.
	if got := formatCurveName(0); got != "" {
		t.Errorf("formatCurveName(0) = %q, want empty", got)
	}
	if got := sanitizeSNI("127.0.0.1"); got != "" {
		t.Errorf("sanitizeSNI(IP) = %q, want empty", got)
	}
	if got := sanitizeSNI(" example.com "); got != "example.com" {
		t.Errorf("sanitizeSNI(host) = %q", got)
	}

	parentCtx, parentCancel := context.WithTimeout(context.Background(), time.Second)
	defer parentCancel()
	subCtx, subCancel := withDefaultTimeout(parentCtx, 5*time.Second)
	subCancel()
	if _, hasDL := subCtx.Deadline(); !hasDL {
		t.Errorf("expected preserved deadline")
	}

	if got := formatProbeError(context.DeadlineExceeded); got != "error: timeout" {
		t.Errorf("formatProbeError(timeout) = %q", got)
	}
	if got := formatProbeError(&net.DNSError{Name: "bad.invalid", Err: "no such host"}); !strings.Contains(got, "bad.invalid") {
		t.Errorf("formatProbeError(DNSError) = %q", got)
	}
	if got := formatProbeError(errors.New("boom")); got != "boom" {
		t.Errorf("formatProbeError(generic) = %q", got)
	}

	// ProbeTLS with WithTLSTimeout against a closed/unreachable port returns error cleanly.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_, portStr, _ := net.SplitHostPort(ln.Addr().String())
	closedPort, _ := strconv.Atoi(portStr)
	ln.Close()

	res := ProbeTLS(context.Background(), "127.0.0.1", uint16(closedPort), "", WithTLSTimeout(200*time.Millisecond))
	if res.Error == "" || res.ServerState != model.ServerStateDesconocido {
		t.Errorf("expected error probing closed port, got %+v", res)
	}
}
