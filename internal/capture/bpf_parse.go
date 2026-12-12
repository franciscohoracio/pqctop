package capture

import (
	"encoding/binary"
	"time"
)

// BPFHeaderSize32 is the size of struct bpf_hdr on macOS (timeval32 + caplen + datalen + hdrlen = 18 bytes, padded to 20).
// On macOS 64-bit, struct bpf_hdr uses struct timeval32 (int32 tv_sec, int32 tv_usec) -> hdrlen is typically 18 or 20.
const minBPFHeaderLen = 18

// BPFWordAlign rounds x up to the BPF word alignment (4 bytes on macOS/BSD).
func BPFWordAlign(x int) int {
	const align = 4
	return (x + (align - 1)) &^ (align - 1)
}

// ParseBPFBuffer iterates through packed struct bpf_hdr records read from /dev/bpf* on macOS
// and invokes fn for each captured packet slice. It is pure and portable so it can be tested
// on any platform.
func ParseBPFBuffer(buf []byte, fn func(pkt []byte, ts time.Time)) int {
	count := 0
	pos := 0
	for pos+minBPFHeaderLen <= len(buf) {
		sec := int64(int32(binary.LittleEndian.Uint32(buf[pos : pos+4])))
		usec := int64(int32(binary.LittleEndian.Uint32(buf[pos+4 : pos+8])))
		capLen := int(binary.LittleEndian.Uint32(buf[pos+8 : pos+12]))
		// datalen := binary.LittleEndian.Uint32(buf[pos+12 : pos+16])
		hdrLen := int(binary.LittleEndian.Uint16(buf[pos+16 : pos+18]))

		if hdrLen < minBPFHeaderLen || pos+hdrLen > len(buf) {
			break
		}
		pktStart := pos + hdrLen
		if capLen < 0 || pktStart+capLen > len(buf) {
			break
		}

		ts := time.Unix(sec, usec*1000).UTC()
		if fn != nil {
			fn(buf[pktStart:pktStart+capLen], ts)
		}
		count++

		step := BPFWordAlign(hdrLen + capLen)
		if step <= 0 {
			break
		}
		pos += step
	}
	return count
}
