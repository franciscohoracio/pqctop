package probe

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"

	"pqc-monitor/internal/model"
)

func buildKEXINITPacket(kexAlgs, hostKeyAlgs []string) []byte {
	var body bytes.Buffer
	body.WriteByte(20) // SSH_MSG_KEXINIT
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

func TestProbeSSHLocalServer(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen failed: %v", err)
	}
	defer ln.Close()

	clientBannerCh := make(chan string, 1)
	extraBytesCh := make(chan int, 1)

	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(3 * time.Second))

		_, _ = io.WriteString(conn, "SSH-2.0-OpenSSH_10.0p2\r\n")
		br := bufio.NewReader(conn)
		line, _ := br.ReadString('\n')
		clientBannerCh <- strings.TrimSpace(line)

		pkt := buildKEXINITPacket(
			[]string{"mlkem768x25519-sha256", "curve25519-sha256"},
			[]string{"ssh-ed25519"},
		)
		_, _ = conn.Write(pkt)

		// Verify the prober closes without sending auth or further packets.
		rest, _ := io.ReadAll(br)
		extraBytesCh <- len(rest)
	}()

	host, portStr, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(portStr)

	res := ProbeSSH(context.Background(), host, uint16(port))
	if res.Error != "" {
		t.Fatalf("ProbeSSH unexpected error: %s", res.Error)
	}
	if res.ServerState != model.ServerStatePQC {
		t.Errorf("ServerState = %q, want %q", res.ServerState, model.ServerStatePQC)
	}
	if res.SSHBanner != "SSH-2.0-OpenSSH_10.0p2" {
		t.Errorf("SSHBanner = %q, want SSH-2.0-OpenSSH_10.0p2", res.SSHBanner)
	}
	if len(res.SSHKEXAlgorithms) == 0 || res.SSHKEXAlgorithms[0] != "mlkem768x25519-sha256" {
		t.Errorf("SSHKEXAlgorithms = %v", res.SSHKEXAlgorithms)
	}

	if gotBanner := <-clientBannerCh; !strings.HasPrefix(gotBanner, "SSH-2.0-") {
		t.Errorf("server received client banner %q, want SSH-2.0-...", gotBanner)
	}
	if extra := <-extraBytesCh; extra != 0 {
		t.Errorf("prober sent %d unexpected bytes after banner (must close without auth)", extra)
	}
}

func TestProbeSSHTimeout(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen failed: %v", err)
	}
	defer ln.Close()

	done := make(chan struct{})
	defer close(done)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		<-done
	}()

	host, portStr, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(portStr)

	res := ProbeSSH(context.Background(), host, uint16(port), WithSSHTimeout(100*time.Millisecond))
	if res.ServerState != model.ServerStateDesconocido {
		t.Errorf("ServerState = %q, want %q", res.ServerState, model.ServerStateDesconocido)
	}
	if res.Error != "error: timeout" {
		t.Errorf("Error = %q, want %q", res.Error, "error: timeout")
	}
}

func TestProbeSSHErrors(t *testing.T) {
	// ProbeSSH dial failure (closed port) and mid-handshake close after banner.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_, portStr, _ := net.SplitHostPort(ln.Addr().String())
	closedPort, _ := strconv.Atoi(portStr)
	ln.Close()

	resClosed := ProbeSSH(context.Background(), "127.0.0.1", uint16(closedPort), WithSSHTimeout(200*time.Millisecond))
	if resClosed.Error == "" || resClosed.ServerState != model.ServerStateDesconocido {
		t.Errorf("expected error dialing closed SSH port, got %+v", resClosed)
	}

	// Server sends banner then closes immediately before KEXINIT.
	ln2, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln2.Close()
	go func() {
		conn, err := ln2.Accept()
		if err != nil {
			return
		}
		_, _ = io.WriteString(conn, "SSH-2.0-OpenSSH_9.9\r\n")
		conn.Close()
	}()
	h2, p2Str, _ := net.SplitHostPort(ln2.Addr().String())
	p2, _ := strconv.Atoi(p2Str)
	resEOF := ProbeSSH(context.Background(), h2, uint16(p2), WithSSHTimeout(500*time.Millisecond))
	if resEOF.Error == "" || resEOF.SSHBanner != "SSH-2.0-OpenSSH_9.9" {
		t.Errorf("expected KEXINIT read error with banner preserved, got %+v", resEOF)
	}
}
