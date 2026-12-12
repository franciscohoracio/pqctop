package handshake

import (
	"bytes"
	"encoding/hex"
	"errors"
	"testing"

	"pqc-monitor/internal/model"
)

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("hex decode %q: %v", s, err)
	}
	return b
}

func TestRFC9001AppendixAKeysAndInitialDecryption(t *testing.T) {
	dcid := mustHex(t, "8394c8f03e515708")
	clientKeys, serverKeys, err := DeriveQUICInitialKeys(dcid)
	if err != nil {
		t.Fatalf("DeriveQUICInitialKeys: %v", err)
	}

	// RFC 9001 Appendix A.1 expected key material.
	wantClientKey := mustHex(t, "1f369613dd76d5467730efcbe3b1a22d")
	wantClientIV := mustHex(t, "fa044b2f42a3fd3b46fb255c")
	wantClientHP := mustHex(t, "9f50449e04a0e810283a1e9933adedd2")
	wantServerKey := mustHex(t, "cf3a5331653c364c88f0f379b6067e37")
	wantServerIV := mustHex(t, "0ac1493ca1905853b0bba03e")
	wantServerHP := mustHex(t, "c206b8d9b9f0f37644430b490eeaa314")

	if !bytes.Equal(clientKeys.Key, wantClientKey) {
		t.Errorf("client key = %x, want %x", clientKeys.Key, wantClientKey)
	}
	if !bytes.Equal(clientKeys.IV, wantClientIV) {
		t.Errorf("client iv = %x, want %x", clientKeys.IV, wantClientIV)
	}
	if !bytes.Equal(clientKeys.HP, wantClientHP) {
		t.Errorf("client hp = %x, want %x", clientKeys.HP, wantClientHP)
	}
	if !bytes.Equal(serverKeys.Key, wantServerKey) {
		t.Errorf("server key = %x, want %x", serverKeys.Key, wantServerKey)
	}
	if !bytes.Equal(serverKeys.IV, wantServerIV) {
		t.Errorf("server iv = %x, want %x", serverKeys.IV, wantServerIV)
	}
	if !bytes.Equal(serverKeys.HP, wantServerHP) {
		t.Errorf("server hp = %x, want %x", serverKeys.HP, wantServerHP)
	}

	// Appendix A.2: Client Initial
	t.Run("RFC 9001 Appendix A.2 Client Initial", func(t *testing.T) {
		pkt := loadFixture(t, "quic_rfc9001_client_initial.bin")
		dec, err := DecryptQUICInitial(pkt, nil, false)
		if err != nil {
			t.Fatalf("DecryptQUICInitial(client): %v", err)
		}
		if dec.PacketNumber != 2 {
			t.Errorf("PacketNumber = %d, want 2", dec.PacketNumber)
		}
		frames, err := ParseQUICInitialFrames(dec.Payload)
		if err != nil {
			t.Fatalf("ParseQUICInitialFrames(client): %v", err)
		}
		if len(frames) != 1 || frames[0].Offset != 0 {
			t.Fatalf("got %d CRYPTO frames, want 1 at offset 0", len(frames))
		}
		ch, err := ParseClientHello(frames[0].Data)
		if err != nil {
			t.Fatalf("ParseClientHello from RFC 9001 A.2: %v", err)
		}
		if ch.SNI != "example.com" {
			t.Errorf("SNI = %q, want example.com", ch.SNI)
		}
		if ch.Version != model.TLSVersion13 {
			t.Errorf("Version = 0x%04x, want 0x%04x", ch.Version, model.TLSVersion13)
		}
	})

	// Appendix A.3: Server Initial
	t.Run("RFC 9001 Appendix A.3 Server Initial", func(t *testing.T) {
		pkt := loadFixture(t, "quic_rfc9001_server_initial.bin")
		dec, err := DecryptQUICInitial(pkt, dcid, true)
		if err != nil {
			t.Fatalf("DecryptQUICInitial(server): %v", err)
		}
		if dec.PacketNumber != 1 {
			t.Errorf("PacketNumber = %d, want 1", dec.PacketNumber)
		}
		frames, err := ParseQUICInitialFrames(dec.Payload)
		if err != nil {
			t.Fatalf("ParseQUICInitialFrames(server): %v", err)
		}
		if len(frames) != 1 || frames[0].Offset != 0 {
			t.Fatalf("got %d CRYPTO frames, want 1 at offset 0", len(frames))
		}
		sh, err := ParseServerHello(frames[0].Data)
		if err != nil {
			t.Fatalf("ParseServerHello from RFC 9001 A.3: %v", err)
		}
		if sh.Version != model.TLSVersion13 || sh.SelectedGroup != 0x001d {
			t.Errorf("ServerHello = %+v, want TLS 1.3 + X25519", sh)
		}
	})
}

func TestQUICBuildAndDecryptRoundTripAndRetry(t *testing.T) {
	dcid := []byte{1, 2, 3, 4, 5, 6, 7, 8}
	scid := []byte{9, 10, 11, 12}
	ch := loadFixture(t, "clienthello_go.bin")
	cryptoFrame, err := BuildQUICCryptoFrame(0, ch[:600])
	if err != nil {
		t.Fatalf("BuildQUICCryptoFrame: %v", err)
	}
	pkt, err := BuildQUICInitialPacket(dcid, dcid, scid, nil, 0, cryptoFrame, false, 1200)
	if err != nil {
		t.Fatalf("BuildQUICInitialPacket: %v", err)
	}
	if len(pkt) < 1200 {
		t.Fatalf("Initial datagram len = %d, want >= 1200", len(pkt))
	}
	dec, err := DecryptQUICInitial(pkt, dcid, false)
	if err != nil {
		t.Fatalf("DecryptQUICInitial roundtrip: %v", err)
	}
	frames, err := ParseQUICInitialFrames(dec.Payload)
	if err != nil || len(frames) != 1 || !bytes.Equal(frames[0].Data, ch[:600]) {
		t.Fatalf("roundtrip CRYPTO mismatch: frames=%d err=%v", len(frames), err)
	}

	// Retry integrity tag validation (RFC 9001 §5.8).
	var retryBody []byte
	retryBody = append(retryBody, 0xf0) // Long header + Fixed + Retry
	retryBody = append(retryBody, 0x00, 0x00, 0x00, 0x01)
	retryBody = append(retryBody, byte(len(scid)))
	retryBody = append(retryBody, scid...)
	newSCID := []byte{0xaa, 0xbb, 0xcc, 0xdd}
	retryBody = append(retryBody, byte(len(newSCID)))
	retryBody = append(retryBody, newSCID...)
	retryBody = append(retryBody, []byte("retry-token-xyz")...)
	tag, err := ComputeQUICRetryIntegrityTag(dcid, retryBody)
	if err != nil {
		t.Fatalf("ComputeQUICRetryIntegrityTag: %v", err)
	}
	retryPkt := append(append([]byte(nil), retryBody...), tag[:]...)

	parsedRetry, err := ParseQUICRetry(retryPkt, dcid)
	if err != nil {
		t.Fatalf("ParseQUICRetry valid: %v", err)
	}
	if string(parsedRetry.RetryToken) != "retry-token-xyz" || !bytes.Equal(parsedRetry.SCID, newSCID) {
		t.Errorf("unexpected Retry parse: %+v", parsedRetry)
	}

	// Tampered tag must fail.
	badRetry := append([]byte(nil), retryPkt...)
	badRetry[len(badRetry)-1] ^= 0xff
	if _, err := ParseQUICRetry(badRetry, dcid); err == nil {
		t.Errorf("expected error for tampered Retry integrity tag")
	}

	// Version Negotiation parsing.
	vn := []byte{
		0x80, 0x00, 0x00, 0x00, 0x00,
		byte(len(scid)), scid[0], scid[1], scid[2], scid[3],
		byte(len(dcid)), dcid[0], dcid[1], dcid[2], dcid[3], dcid[4], dcid[5], dcid[6], dcid[7],
		0x6b, 0x33, 0x43, 0xcf, // QUIC v2 only
	}
	vers, ok, err := ParseQUICVersionNegotiation(vn)
	if err != nil || !ok || len(vers) != 1 || vers[0] != 0x6b3343cf {
		t.Errorf("ParseQUICVersionNegotiation = (%x, %v, %v)", vers, ok, err)
	}
}

func TestParseQUICFramesAndCryptoAssembler(t *testing.T) {
	ch := loadFixture(t, "clienthello_go.bin")
	split := len(ch) / 2

	// Build two packets carrying out-of-order CRYPTO frames mixed with PADDING, PING, and ACK.
	f2, err := BuildQUICCryptoFrame(uint64(split), ch[split:])
	if err != nil {
		t.Fatal(err)
	}
	f1, err := BuildQUICCryptoFrame(0, ch[:split])
	if err != nil {
		t.Fatal(err)
	}

	// Packet 1 arrives first with PADDING + PING + ACK + second half of CRYPTO.
	pkt1Payload := []byte{
		0x00, 0x00, // PADDING
		0x01,                   // PING
		0x02, 0x05, 0x00, 0x00, 0x01, // ACK (largest=5, delay=0, rangeCount=0, firstRange=1)
	}
	pkt1Payload = append(pkt1Payload, f2...)

	// Packet 2 arrives later with first half of CRYPTO + PADDING.
	pkt2Payload := append([]byte(nil), f1...)
	pkt2Payload = append(pkt2Payload, 0x00, 0x00)

	asm := NewCryptoAssembler(MaxCryptoAssemblerBytes)
	frames1, err := ParseQUICInitialFrames(pkt1Payload)
	if err != nil || len(frames1) != 1 {
		t.Fatalf("ParseQUICInitialFrames(pkt1) = (%d, %v)", len(frames1), err)
	}
	if err := asm.Add(frames1[0].Offset, frames1[0].Data); err != nil {
		t.Fatalf("asm.Add(pkt1): %v", err)
	}
	if len(asm.Contiguous()) != 0 {
		t.Fatalf("expected 0 contiguous bytes before offset 0 arrives, got %d", len(asm.Contiguous()))
	}

	frames2, err := ParseQUICInitialFrames(pkt2Payload)
	if err != nil || len(frames2) != 1 {
		t.Fatalf("ParseQUICInitialFrames(pkt2) = (%d, %v)", len(frames2), err)
	}
	if err := asm.Add(frames2[0].Offset, frames2[0].Data); err != nil {
		t.Fatalf("asm.Add(pkt2): %v", err)
	}

	got := asm.Contiguous()
	if !bytes.Equal(got, ch) {
		t.Fatalf("reassembled CRYPTO length = %d, want %d", len(got), len(ch))
	}
	parsed, err := ParseClientHello(got)
	if err != nil {
		t.Fatalf("ParseClientHello on reassembled CRYPTO: %v", err)
	}
	if parsed.SNI != "go.dev" || !parsed.ClientOfferedPQC {
		t.Errorf("unexpected parsed ClientHello: %+v", parsed)
	}

	// Exceeding the 16 KiB limit discards the buffer and returns ErrCryptoLimitExceeded.
	asmLimit := NewCryptoAssembler(MaxCryptoAssemblerBytes)
	if err := asmLimit.Add(0, make([]byte, 1024)); err != nil {
		t.Fatalf("unexpected error under limit: %v", err)
	}
	err = asmLimit.Add(MaxCryptoAssemblerBytes-10, make([]byte, 20))
	if !errors.Is(err, ErrCryptoLimitExceeded) {
		t.Fatalf("expected ErrCryptoLimitExceeded, got %v", err)
	}
	if !asmLimit.Exceeded() {
		t.Errorf("expected Exceeded() == true")
	}
	if len(asmLimit.Contiguous()) != 0 {
		t.Errorf("expected discarded buffer after limit exceeded")
	}
}
