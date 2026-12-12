package probe

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"strconv"
	"time"

	"pqc-monitor/internal/handshake"
	"pqc-monitor/internal/model"
)

const (
	quicMinInitialDatagram = 1200
	quicMaxCryptoChunk     = 1050
	quicMaxRetries         = 2
)

type quicOptions struct {
	timeout time.Duration
}

// QUICOption configures ProbeQUIC.
type QUICOption func(*quicOptions)

// WithQUICTimeout overrides the default 3s timeout for a QUIC probe.
func WithQUICTimeout(d time.Duration) QUICOption {
	return func(o *quicOptions) {
		if d > 0 {
			o.timeout = d
		}
	}
}

// ProbeQUIC sends a QUIC v1 Initial packet containing a TLS 1.3 ClientHello (ALPN h3,
// hybrid PQC curves first), decrypts the server's Initial response per RFC 9001, extracts
// the negotiated group from ServerHello, and closes without completing the handshake.
func ProbeQUIC(ctx context.Context, host string, port uint16, sni string, opts ...QUICOption) model.ProbeResult {
	cfg := quicOptions{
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
		Transport: model.TransportQUIC,
		Protocol:  "tls",
		SNI:       cleanSNI,
		ProbedAt:  now,
	}

	probeCtx, cancel := withDefaultTimeout(ctx, cfg.timeout)
	defer cancel()

	dcid := make([]byte, 8)
	scid := make([]byte, 8)
	_, _ = rand.Read(dcid)
	_, _ = rand.Read(scid)

	clientHello, err := generateQUICClientHello(probeCtx, cleanSNI, scid)
	if err != nil {
		res.Error = fmt.Sprintf("error generando ClientHello QUIC: %v", err)
		res.ServerState, res.Reason = model.ClassifyServer(res)
		return res
	}

	addr := net.JoinHostPort(host, strconv.Itoa(int(port)))
	dialer := &net.Dialer{Timeout: cfg.timeout}
	conn, err := dialer.DialContext(probeCtx, "udp", addr)
	if err != nil {
		res.Error = formatProbeError(err)
		res.ServerState, res.Reason = model.ClassifyServer(res)
		return res
	}
	defer conn.Close()

	var token []byte
	var pn uint64
	sendInitials := func() error {
		dgrams, err := buildQUICInitialDatagrams(dcid, scid, token, clientHello, &pn)
		if err != nil {
			return err
		}
		for _, dg := range dgrams {
			if _, err := conn.Write(dg); err != nil {
				return err
			}
		}
		return nil
	}

	if err := sendInitials(); err != nil {
		res.Error = formatProbeError(err)
		res.ServerState, res.Reason = model.ClassifyServer(res)
		return res
	}

	asm := handshake.NewCryptoAssembler(handshake.MaxCryptoAssemblerBytes)
	retried := false
	timeouts := 0
	perAttempt := cfg.timeout / time.Duration(quicMaxRetries+1)
	if perAttempt < 50*time.Millisecond {
		perAttempt = 50 * time.Millisecond
	}

	buf := make([]byte, 4096)
	for {
		if err := probeCtx.Err(); err != nil {
			res.Error = formatProbeError(err)
			res.ServerState, res.Reason = model.ClassifyServer(res)
			return res
		}

		readDL := time.Now().Add(perAttempt)
		if ctxDL, ok := probeCtx.Deadline(); ok && ctxDL.Before(readDL) {
			readDL = ctxDL
		}
		_ = conn.SetReadDeadline(readDL)

		n, err := conn.Read(buf)
		if err != nil {
			if isTimeoutError(err) {
				if probeCtx.Err() == nil && timeouts < quicMaxRetries {
					timeouts++
					if sendErr := sendInitials(); sendErr != nil {
						res.Error = formatProbeError(sendErr)
						res.ServerState, res.Reason = model.ClassifyServer(res)
						return res
					}
					continue
				}
				res.Error = "error: timeout"
				res.ServerState, res.Reason = model.ClassifyServer(res)
				return res
			}
			res.Error = formatProbeError(err)
			res.ServerState, res.Reason = model.ClassifyServer(res)
			return res
		}

		dgram := buf[:n]

		// Handle Version Negotiation packet.
		if versions, isVN, vnErr := handshake.ParseQUICVersionNegotiation(dgram); isVN {
			if vnErr != nil {
				continue
			}
			supportsV1 := false
			for _, v := range versions {
				if v == handshake.QUICVersion1 {
					supportsV1 = true
					break
				}
			}
			if !supportsV1 {
				res.Error = "versión QUIC no soportada"
				res.Reason = "versión QUIC no soportada"
				res.ServerState = model.ServerStateDesconocido
				return res
			}
			continue
		}

		// Walk coalesced QUIC packets inside the UDP datagram.
		pos := 0
		for pos < len(dgram) {
			pkt := dgram[pos:]
			if !handshake.IsQUICLongHeader(pkt[0]) {
				break
			}
			hdr, err := handshake.ParseQUICLongHeader(pkt)
			if err != nil {
				break
			}

			if hdr.Version == handshake.QUICVersion1 && hdr.PacketType == handshake.QUICLongPacketRetry {
				if !retried {
					retryPkt, rErr := handshake.ParseQUICRetry(pkt, dcid)
					if rErr == nil {
						retried = true
						dcid = retryPkt.SCID
						token = retryPkt.RetryToken
						asm.Reset()
						if sendErr := sendInitials(); sendErr != nil {
							res.Error = formatProbeError(sendErr)
							res.ServerState, res.Reason = model.ClassifyServer(res)
							return res
						}
					}
				}
				break
			}

			if hdr.Version == handshake.QUICVersion1 && hdr.PacketType == handshake.QUICLongPacketInitial {
				dec, dErr := handshake.DecryptQUICInitial(pkt[:hdr.PacketEnd], dcid, true)
				if dErr == nil {
					frames, _ := handshake.ParseQUICInitialFrames(dec.Payload)
					for _, fr := range frames {
						if err := asm.Add(fr.Offset, fr.Data); err != nil {
							res.Error = err.Error()
							res.ServerState, res.Reason = model.ClassifyServer(res)
							return res
						}
					}
					if contiguous := asm.Contiguous(); len(contiguous) > 0 {
						sh, shErr := handshake.ParseServerHello(contiguous)
						if shErr == nil {
							res.TLSVersion = sh.Version
							res.TLSVersionName = handshake.TLSVersionName(sh.Version)
							if sh.CipherSuite != 0 {
								res.CipherSuite = tls.CipherSuiteName(sh.CipherSuite)
							}
							res.CurveID = sh.SelectedGroup
							res.CurveName = handshake.TLSGroupName(sh.SelectedGroup)
							res.ServerState, res.Reason = model.ClassifyServer(res)
							return res
						}
						if !errors.Is(shErr, handshake.ErrIncompleteHandshake) {
							res.Error = shErr.Error()
							res.ServerState, res.Reason = model.ClassifyServer(res)
							return res
						}
					}
				}
			}

			if hdr.PacketEnd <= 0 || hdr.PacketEnd > len(pkt) {
				break
			}
			pos += hdr.PacketEnd
		}
	}
}

func generateQUICClientHello(ctx context.Context, sni string, scid []byte) ([]byte, error) {
	qc := tls.QUICClient(&tls.QUICConfig{
		TLSConfig: &tls.Config{
			InsecureSkipVerify: true,
			ServerName:         sni,
			MinVersion:         tls.VersionTLS13,
			CurvePreferences:   hybridFirstCurves,
			NextProtos:         []string{"h3"},
		},
	})
	defer qc.Close()

	tp := encodeMinimalQUICTransportParams(scid)
	qc.SetTransportParameters(tp)
	if err := qc.Start(ctx); err != nil {
		return nil, err
	}

	var out []byte
	for {
		ev := qc.NextEvent()
		switch ev.Kind {
		case tls.QUICWriteData:
			if ev.Level == tls.QUICEncryptionLevelInitial {
				out = append(out, ev.Data...)
			}
		case tls.QUICNoEvent:
			if len(out) == 0 {
				return nil, errors.New("tls.QUICClient no emitió datos Initial")
			}
			return out, nil
		}
	}
}

// encodeMinimalQUICTransportParams encodes minimal RFC 9000 §18.2 transport parameters:
// max_idle_timeout (0x01), initial_max_data (0x04), initial_max_stream_data_* (0x05-0x07),
// initial_max_streams_* (0x08-0x09), and initial_source_connection_id (0x0f).
func encodeMinimalQUICTransportParams(scid []byte) []byte {
	var out []byte
	appendVarIntParam := func(id, val uint64) {
		valBytes, _ := handshake.AppendQUICVarInt(nil, val)
		out, _ = handshake.AppendQUICVarInt(out, id)
		out, _ = handshake.AppendQUICVarInt(out, uint64(len(valBytes)))
		out = append(out, valBytes...)
	}
	appendVarIntParam(0x01, 5000)  // max_idle_timeout = 5000ms
	appendVarIntParam(0x04, 65536) // initial_max_data
	appendVarIntParam(0x05, 65536) // initial_max_stream_data_bidi_local
	appendVarIntParam(0x06, 65536) // initial_max_stream_data_bidi_remote
	appendVarIntParam(0x07, 65536) // initial_max_stream_data_uni
	appendVarIntParam(0x08, 16)    // initial_max_streams_bidi
	appendVarIntParam(0x09, 16)    // initial_max_streams_uni

	// initial_source_connection_id (0x0f)
	out, _ = handshake.AppendQUICVarInt(out, 0x0f)
	out, _ = handshake.AppendQUICVarInt(out, uint64(len(scid)))
	out = append(out, scid...)
	return out
}

func buildQUICInitialDatagrams(dcid, scid, token, clientHello []byte, pn *uint64) ([][]byte, error) {
	var dgrams [][]byte
	for off := 0; off < len(clientHello); off += quicMaxCryptoChunk {
		end := off + quicMaxCryptoChunk
		if end > len(clientHello) {
			end = len(clientHello)
		}
		frame, err := handshake.BuildQUICCryptoFrame(uint64(off), clientHello[off:end])
		if err != nil {
			return nil, err
		}
		pkt, err := handshake.BuildQUICInitialPacket(dcid, dcid, scid, token, *pn, frame, false, quicMinInitialDatagram)
		if err != nil {
			return nil, err
		}
		*pn++
		dgrams = append(dgrams, pkt)
	}
	return dgrams, nil
}
