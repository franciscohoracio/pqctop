package probe

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"pqc-monitor/internal/handshake"
	"pqc-monitor/internal/model"
)

func selfSignedTestCert(t *testing.T, dnsName string) tls.Certificate {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: dnsName},
		DNSNames:     []string{dnsName},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}
}

type mockQUICMode int

const (
	mockQUICNormal mockQUICMode = iota
	mockQUICRetryOnce
	mockQUICVersionNegNoV1
	mockQUICSilent
)

func startMockQUICResponder(t *testing.T, curves []tls.CurveID, mode mockQUICMode) (string, uint16, *atomic.Int32, func()) {
	t.Helper()
	cert := selfSignedTestCert(t, "quic.example.test")

	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenPacket udp: %v", err)
	}

	var recvCount atomic.Int32
	done := make(chan struct{})

	go func() {
		defer close(done)
		buf := make([]byte, 4096)
		asm := handshake.NewCryptoAssembler(handshake.MaxCryptoAssemblerBytes)
		sentRetry := false
		retrySCID := []byte{0xde, 0xad, 0xbe, 0xef, 0x01, 0x02, 0x03, 0x04}
		retryToken := []byte("valid-retry-token")
		var activeDCID []byte

		for {
			_ = pc.SetReadDeadline(time.Now().Add(2 * time.Second))
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			recvCount.Add(1)
			pkt := append([]byte(nil), buf[:n]...)

			if mode == mockQUICSilent {
				continue
			}

			hdr, err := handshake.ParseQUICLongHeader(pkt)
			if err != nil {
				continue
			}

			if mode == mockQUICVersionNegNoV1 {
				vn := []byte{0x80, 0, 0, 0, 0}
				vn = append(vn, byte(len(hdr.SCID)))
				vn = append(vn, hdr.SCID...)
				vn = append(vn, byte(len(hdr.DCID)))
				vn = append(vn, hdr.DCID...)
				// Advertise only QUIC v2 (0x6b3343cf), NOT v1.
				vn = append(vn, 0x6b, 0x33, 0x43, 0xcf)
				_, _ = pc.WriteTo(vn, addr)
				return
			}

			if mode == mockQUICRetryOnce && !sentRetry {
				if len(hdr.Token) == 0 {
					sentRetry = true
					var retryBody []byte
					retryBody = append(retryBody, 0xf0, 0x00, 0x00, 0x00, 0x01)
					retryBody = append(retryBody, byte(len(hdr.SCID)))
					retryBody = append(retryBody, hdr.SCID...)
					retryBody = append(retryBody, byte(len(retrySCID)))
					retryBody = append(retryBody, retrySCID...)
					retryBody = append(retryBody, retryToken...)
					tag, err := handshake.ComputeQUICRetryIntegrityTag(hdr.DCID, retryBody)
					if err != nil {
						return
					}
					retryPkt := append(retryBody, tag[:]...)
					_, _ = pc.WriteTo(retryPkt, addr)
					asm.Reset()
					continue
				}
			}

			if activeDCID == nil || string(activeDCID) != string(hdr.DCID) {
				activeDCID = append([]byte(nil), hdr.DCID...)
				asm.Reset()
			}

			dec, err := handshake.DecryptQUICInitial(pkt, activeDCID, false)
			if err != nil {
				continue
			}
			frames, err := handshake.ParseQUICInitialFrames(dec.Payload)
			if err != nil {
				continue
			}
			for _, fr := range frames {
				_ = asm.Add(fr.Offset, fr.Data)
			}
			chBytes := asm.Contiguous()
			if _, err := handshake.ParseClientHello(chBytes); err != nil {
				continue
			}

			// Feed complete ClientHello to crypto/tls.QUICServer to generate a genuine ServerHello.
			qs := tls.QUICServer(&tls.QUICConfig{
				TLSConfig: &tls.Config{
					Certificates:     []tls.Certificate{cert},
					MinVersion:       tls.VersionTLS13,
					CurvePreferences: curves,
					NextProtos:       []string{"h3"},
				},
			})
			qs.SetTransportParameters(encodeMinimalQUICTransportParams(hdr.DCID))
			if err := qs.Start(context.Background()); err != nil {
				qs.Close()
				return
			}
			_ = qs.HandleData(tls.QUICEncryptionLevelInitial, chBytes)

			var shCrypto []byte
			for {
				ev := qs.NextEvent()
				if ev.Kind == tls.QUICWriteData && ev.Level == tls.QUICEncryptionLevelInitial {
					shCrypto = append(shCrypto, ev.Data...)
				} else if ev.Kind == tls.QUICNoEvent {
					break
				}
			}
			qs.Close()

			if len(shCrypto) == 0 {
				return
			}
			// Send ServerHello back in one or two Initial packets.
			var srvPN uint64
			for off := 0; off < len(shCrypto); off += quicMaxCryptoChunk {
				end := off + quicMaxCryptoChunk
				if end > len(shCrypto) {
					end = len(shCrypto)
				}
				cf, _ := handshake.BuildQUICCryptoFrame(uint64(off), shCrypto[off:end])
				spkt, err := handshake.BuildQUICInitialPacket(activeDCID, hdr.SCID, activeDCID, nil, srvPN, cf, true, 0)
				if err != nil {
					return
				}
				srvPN++
				_, _ = pc.WriteTo(spkt, addr)
			}
			return
		}
	}()

	host, portStr, _ := net.SplitHostPort(pc.LocalAddr().String())
	port, _ := strconv.Atoi(portStr)
	cleanup := func() {
		pc.Close()
		<-done
	}
	return host, uint16(port), &recvCount, cleanup
}

func TestProbeQUICVariants(t *testing.T) {
	t.Run("Servidor QUIC con X25519MLKEM768 (pqc)", func(t *testing.T) {
		host, port, _, cleanup := startMockQUICResponder(t, []tls.CurveID{tls.X25519MLKEM768, tls.X25519}, mockQUICNormal)
		defer cleanup()

		res := ProbeQUIC(context.Background(), host, port, "quic.example.test")
		if res.Error != "" {
			t.Fatalf("ProbeQUIC unexpected error: %s", res.Error)
		}
		if res.Transport != model.TransportQUIC {
			t.Errorf("Transport = %q, want %q", res.Transport, model.TransportQUIC)
		}
		if res.ServerState != model.ServerStatePQC {
			t.Errorf("ServerState = %q, want %q (curve=%s)", res.ServerState, model.ServerStatePQC, res.CurveName)
		}
		if res.CurveID != model.CurveX25519MLKEM768 || res.CurveName != "X25519MLKEM768" {
			t.Errorf("Curve = (0x%04x, %q), want X25519MLKEM768", res.CurveID, res.CurveName)
		}
		if res.TLSVersion != model.TLSVersion13 {
			t.Errorf("TLSVersion = 0x%04x, want TLS 1.3", res.TLSVersion)
		}
	})

	t.Run("Servidor QUIC solo X25519 (clasico)", func(t *testing.T) {
		host, port, _, cleanup := startMockQUICResponder(t, []tls.CurveID{tls.X25519}, mockQUICNormal)
		defer cleanup()

		res := ProbeQUIC(context.Background(), host, port, "quic.example.test")
		if res.Error != "" {
			t.Fatalf("ProbeQUIC unexpected error: %s", res.Error)
		}
		if res.ServerState != model.ServerStateClasico {
			t.Errorf("ServerState = %q, want %q", res.ServerState, model.ServerStateClasico)
		}
		if res.CurveName != "X25519" {
			t.Errorf("CurveName = %q, want X25519", res.CurveName)
		}
	})

	t.Run("Servidor QUIC con Retry válido", func(t *testing.T) {
		host, port, _, cleanup := startMockQUICResponder(t, []tls.CurveID{tls.X25519MLKEM768}, mockQUICRetryOnce)
		defer cleanup()

		res := ProbeQUIC(context.Background(), host, port, "quic.example.test")
		if res.Error != "" {
			t.Fatalf("ProbeQUIC Retry unexpected error: %s", res.Error)
		}
		if res.ServerState != model.ServerStatePQC || res.CurveName != "X25519MLKEM768" {
			t.Errorf("ProbeQUIC after Retry = (state=%q, curve=%q), want (pqc, X25519MLKEM768)", res.ServerState, res.CurveName)
		}
	})

	t.Run("Version Negotiation sin QUIC v1", func(t *testing.T) {
		host, port, _, cleanup := startMockQUICResponder(t, []tls.CurveID{tls.X25519}, mockQUICVersionNegNoV1)
		defer cleanup()

		res := ProbeQUIC(context.Background(), host, port, "quic.example.test")
		if res.ServerState != model.ServerStateDesconocido {
			t.Errorf("ServerState = %q, want %q", res.ServerState, model.ServerStateDesconocido)
		}
		if res.Reason != "versión QUIC no soportada" {
			t.Errorf("Reason = %q, want %q", res.Reason, "versión QUIC no soportada")
		}
	})

	t.Run("Sin respuesta UDP con dos reintentos -> timeout", func(t *testing.T) {
		host, port, recvCount, cleanup := startMockQUICResponder(t, []tls.CurveID{tls.X25519}, mockQUICSilent)
		defer cleanup()

		res := ProbeQUIC(context.Background(), host, port, "quic.example.test", WithQUICTimeout(300*time.Millisecond))
		if res.ServerState != model.ServerStateDesconocido {
			t.Errorf("ServerState = %q, want %q", res.ServerState, model.ServerStateDesconocido)
		}
		if res.Reason != "error: timeout" {
			t.Errorf("Reason = %q, want %q", res.Reason, "error: timeout")
		}
		// Initial send + 2 retries = 3 flights (each flight has >=1 datagram, >=2 for ML-KEM ClientHello).
		if got := recvCount.Load(); got < 3 {
			t.Errorf("expected at least 3 datagrams (initial + 2 retries), got %d", got)
		}
	})
}
