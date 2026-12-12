package handshake

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"sort"
)

const (
	// QUICVersion1 is the QUIC v1 version identifier (RFC 9000).
	QUICVersion1 uint32 = 0x00000001

	// QUICLongPacketInitial is the 2-bit long header packet type for Initial packets.
	QUICLongPacketInitial uint8 = 0x00
	// QUICLongPacket0RTT is the 2-bit long header packet type for 0-RTT packets.
	QUICLongPacket0RTT uint8 = 0x01
	// QUICLongPacketHandshake is the 2-bit long header packet type for Handshake packets.
	QUICLongPacketHandshake uint8 = 0x02
	// QUICLongPacketRetry is the 2-bit long header packet type for Retry packets.
	QUICLongPacketRetry uint8 = 0x03

	// MaxCryptoAssemblerBytes caps the total reassembled CRYPTO stream size (16 KiB).
	MaxCryptoAssemblerBytes = 16 * 1024

	quicFramePadding         uint64 = 0x00
	quicFramePing            uint64 = 0x01
	quicFrameACK             uint64 = 0x02
	quicFrameACKECN          uint64 = 0x03
	quicFrameCrypto          uint64 = 0x06
	quicFrameConnClose       uint64 = 0x1c
	quicFrameConnCloseApp    uint64 = 0x1d
)

var (
	// quicV1InitialSalt is the RFC 9001 §5.2 salt for QUIC v1 Initial packets.
	quicV1InitialSalt = []byte{
		0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3,
		0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad,
		0xcc, 0xbb, 0x7f, 0x0a,
	}

	// RFC 9001 §5.8 Retry Integrity Tag key and nonce for QUIC v1.
	quicV1RetryKey = []byte{
		0xbe, 0x0c, 0x69, 0x0b, 0x9f, 0x66, 0x57, 0x5a,
		0x1d, 0x76, 0x6b, 0x54, 0xe3, 0x68, 0xc8, 0x4e,
	}
	quicV1RetryNonce = []byte{
		0x46, 0x15, 0x99, 0xd3, 0x5d, 0x63, 0x2b, 0xf2,
		0x23, 0x98, 0x25, 0xbb,
	}

	// ErrCryptoLimitExceeded is returned when CRYPTO frame offsets/lengths exceed 16 KiB.
	ErrCryptoLimitExceeded = errors.New("flujo CRYPTO excede el límite de 16 KiB")
)

// QUICLongHeader holds parsed fields of a QUIC long header packet.
type QUICLongHeader struct {
	FirstByte  byte
	PacketType uint8
	Version    uint32
	DCID       []byte
	SCID       []byte
	Token      []byte
	// PayloadLength is the RFC 9000 Length field for Initial/0-RTT/Handshake packets.
	PayloadLength uint64
	// PacketNumberOffset is the offset in the packet where the Packet Number field begins.
	PacketNumberOffset int
	// PacketEnd is the end byte offset of this packet inside the datagram.
	PacketEnd int
}

// QUICInitialKeys holds the AES-128-GCM key, IV, and header protection key for one direction.
type QUICInitialKeys struct {
	Key []byte
	IV  []byte
	HP  []byte
}

// QUICInitialPacket holds a decrypted QUIC v1 Initial packet.
type QUICInitialPacket struct {
	Header       QUICLongHeader
	PacketNumber uint64
	Payload      []byte
}

// QUICCryptoFrame represents a single QUIC CRYPTO frame extracted from an Initial payload.
type QUICCryptoFrame struct {
	Offset uint64
	Data   []byte
}

// QUICRetryPacket represents a parsed QUIC v1 Retry packet.
type QUICRetryPacket struct {
	Version      uint32
	DCID         []byte
	SCID         []byte
	RetryToken   []byte
	IntegrityTag [16]byte
}

// IsQUICLongHeader reports whether the first byte indicates a QUIC long header.
func IsQUICLongHeader(b byte) bool {
	return b&0x80 != 0
}

// IsQUICInitialFirstByte reports whether the first byte matches a QUIC v1 Initial packet
// (Long Header=1, Fixed Bit=1, Type=00 -> top nibble 0xc0).
func IsQUICInitialFirstByte(b byte) bool {
	return b&0xf0 == 0xc0
}

// DecodeQUICVarInt decodes an RFC 9000 §16 variable-length integer from data.
func DecodeQUICVarInt(data []byte) (val uint64, n int, err error) {
	if len(data) == 0 {
		return 0, 0, errors.New("varint QUIC vacío")
	}
	prefix := data[0] >> 6
	length := 1 << prefix
	if len(data) < length {
		return 0, 0, errors.New("varint QUIC truncado")
	}
	v := uint64(data[0] & 0x3f)
	for i := 1; i < length; i++ {
		v = (v << 8) | uint64(data[i])
	}
	return v, length, nil
}

// AppendQUICVarInt appends an RFC 9000 §16 variable-length integer to dst.
func AppendQUICVarInt(dst []byte, v uint64) ([]byte, error) {
	switch {
	case v <= 63:
		return append(dst, byte(v)), nil
	case v <= 16383:
		return append(dst, byte(0x40|(v>>8)), byte(v)), nil
	case v <= 1073741823:
		return append(dst, byte(0x80|(v>>24)), byte(v>>16), byte(v>>8), byte(v)), nil
	case v <= 4611686018427387903:
		return append(dst,
			byte(0xc0|(v>>56)), byte(v>>48), byte(v>>40), byte(v>>32),
			byte(v>>24), byte(v>>16), byte(v>>8), byte(v),
		), nil
	default:
		return nil, fmt.Errorf("valor varint QUIC fuera de rango: %d", v)
	}
}

// ParseQUICLongHeader parses the unencrypted portion of a QUIC long header packet.
func ParseQUICLongHeader(pkt []byte) (*QUICLongHeader, error) {
	if len(pkt) < 7 {
		return nil, errors.New("cabecera larga QUIC truncada")
	}
	if !IsQUICLongHeader(pkt[0]) {
		return nil, errors.New("el paquete QUIC no tiene cabecera larga")
	}

	version := binary.BigEndian.Uint32(pkt[1:5])
	pos := 5

	dcidLen := int(pkt[pos])
	pos++
	if len(pkt)-pos < dcidLen+1 {
		return nil, errors.New("cabecera QUIC truncada en DCID")
	}
	dcid := append([]byte(nil), pkt[pos:pos+dcidLen]...)
	pos += dcidLen

	scidLen := int(pkt[pos])
	pos++
	if len(pkt)-pos < scidLen {
		return nil, errors.New("cabecera QUIC truncada en SCID")
	}
	scid := append([]byte(nil), pkt[pos:pos+scidLen]...)
	pos += scidLen

	hdr := &QUICLongHeader{
		FirstByte:  pkt[0],
		PacketType: (pkt[0] & 0x30) >> 4,
		Version:    version,
		DCID:       dcid,
		SCID:       scid,
		PacketEnd:  len(pkt),
	}

	// Version Negotiation has version == 0.
	if version == 0 {
		return hdr, nil
	}

	if pkt[0]&0x40 == 0 {
		return nil, errors.New("bit fijo de cabecera QUIC ausente")
	}

	switch hdr.PacketType {
	case QUICLongPacketRetry:
		return hdr, nil
	case QUICLongPacketInitial:
		tokLen, n, err := DecodeQUICVarInt(pkt[pos:])
		if err != nil {
			return nil, fmt.Errorf("longitud de token Initial: %w", err)
		}
		pos += n
		if tokLen > uint64(len(pkt)-pos) {
			return nil, errors.New("token Initial truncado")
		}
		if tokLen > 0 {
			hdr.Token = append([]byte(nil), pkt[pos:pos+int(tokLen)]...)
			pos += int(tokLen)
		}
	}

	// Initial, 0-RTT, and Handshake carry a varint Length field.
	payLen, n, err := DecodeQUICVarInt(pkt[pos:])
	if err != nil {
		return nil, fmt.Errorf("longitud de paquete QUIC: %w", err)
	}
	pos += n
	if payLen > uint64(len(pkt)-pos) {
		return nil, errors.New("carga útil de paquete QUIC truncada")
	}
	hdr.PayloadLength = payLen
	hdr.PacketNumberOffset = pos
	hdr.PacketEnd = pos + int(payLen)
	return hdr, nil
}

// ParseQUICVersionNegotiation returns the list of supported versions if pkt is a QUIC
// Version Negotiation packet (Version == 0). Returns ok=false if pkt is not Version Negotiation.
func ParseQUICVersionNegotiation(pkt []byte) (versions []uint32, ok bool, err error) {
	hdr, err := ParseQUICLongHeader(pkt)
	if err != nil {
		return nil, false, err
	}
	if hdr.Version != 0 {
		return nil, false, nil
	}
	off := 5 + 1 + len(hdr.DCID) + 1 + len(hdr.SCID)
	rem := pkt[off:]
	if len(rem) == 0 || len(rem)%4 != 0 {
		return nil, true, errors.New("paquete Version Negotiation QUIC malformado")
	}
	versions = make([]uint32, 0, len(rem)/4)
	for i := 0; i < len(rem); i += 4 {
		versions = append(versions, binary.BigEndian.Uint32(rem[i:i+4]))
	}
	return versions, true, nil
}

// ParseQUICRetry parses a QUIC v1 Retry packet and validates its RFC 9001 §5.8 integrity tag
// against originalDCID.
func ParseQUICRetry(pkt []byte, originalDCID []byte) (*QUICRetryPacket, error) {
	hdr, err := ParseQUICLongHeader(pkt)
	if err != nil {
		return nil, err
	}
	if hdr.Version != QUICVersion1 || hdr.PacketType != QUICLongPacketRetry {
		return nil, errors.New("no es un paquete Retry QUIC v1")
	}
	off := 5 + 1 + len(hdr.DCID) + 1 + len(hdr.SCID)
	if len(pkt)-off < 16 {
		return nil, errors.New("paquete Retry truncado (sin etiqueta de integridad)")
	}
	bodyWithoutTag := pkt[:len(pkt)-16]
	tagSlice := pkt[len(pkt)-16:]
	retryToken := append([]byte(nil), pkt[off:len(pkt)-16]...)

	expectedTag, err := ComputeQUICRetryIntegrityTag(originalDCID, bodyWithoutTag)
	if err != nil {
		return nil, err
	}
	if subtle.ConstantTimeCompare(tagSlice, expectedTag[:]) != 1 {
		return nil, errors.New("etiqueta de integridad de Retry inválida")
	}

	var tag [16]byte
	copy(tag[:], tagSlice)
	return &QUICRetryPacket{
		Version:      hdr.Version,
		DCID:         hdr.DCID,
		SCID:         hdr.SCID,
		RetryToken:   retryToken,
		IntegrityTag: tag,
	}, nil
}

// ComputeQUICRetryIntegrityTag computes the 16-byte RFC 9001 §5.8 Retry Integrity Tag for QUIC v1.
func ComputeQUICRetryIntegrityTag(originalDCID, retryPacketWithoutTag []byte) ([16]byte, error) {
	var tag [16]byte
	if len(originalDCID) > 255 {
		return tag, errors.New("originalDCID demasiado largo")
	}
	block, err := aes.NewCipher(quicV1RetryKey)
	if err != nil {
		return tag, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return tag, err
	}
	pseudo := make([]byte, 0, 1+len(originalDCID)+len(retryPacketWithoutTag))
	pseudo = append(pseudo, byte(len(originalDCID)))
	pseudo = append(pseudo, originalDCID...)
	pseudo = append(pseudo, retryPacketWithoutTag...)

	sealed := aead.Seal(nil, quicV1RetryNonce, nil, pseudo)
	copy(tag[:], sealed)
	return tag, nil
}

// DeriveQUICInitialKeys derives the client and server Initial keys from the client's
// Destination Connection ID per RFC 9001 §5.2.
func DeriveQUICInitialKeys(dcid []byte) (clientKeys, serverKeys QUICInitialKeys, err error) {
	initialSecret, err := hkdf.Extract(sha256.New, dcid, quicV1InitialSalt)
	if err != nil {
		return clientKeys, serverKeys, fmt.Errorf("hkdf extract Initial: %w", err)
	}
	clientSecret, err := hkdfExpandLabel(initialSecret, "client in", nil, 32)
	if err != nil {
		return clientKeys, serverKeys, err
	}
	serverSecret, err := hkdfExpandLabel(initialSecret, "server in", nil, 32)
	if err != nil {
		return clientKeys, serverKeys, err
	}
	clientKeys, err = expandQUICKeySet(clientSecret)
	if err != nil {
		return clientKeys, serverKeys, err
	}
	serverKeys, err = expandQUICKeySet(serverSecret)
	if err != nil {
		return clientKeys, serverKeys, err
	}
	return clientKeys, serverKeys, nil
}

func expandQUICKeySet(secret []byte) (QUICInitialKeys, error) {
	key, err := hkdfExpandLabel(secret, "quic key", nil, 16)
	if err != nil {
		return QUICInitialKeys{}, err
	}
	iv, err := hkdfExpandLabel(secret, "quic iv", nil, 12)
	if err != nil {
		return QUICInitialKeys{}, err
	}
	hp, err := hkdfExpandLabel(secret, "quic hp", nil, 16)
	if err != nil {
		return QUICInitialKeys{}, err
	}
	return QUICInitialKeys{Key: key, IV: iv, HP: hp}, nil
}

func hkdfExpandLabel(secret []byte, label string, context []byte, length int) ([]byte, error) {
	const prefix = "tls13 "
	fullLen := len(prefix) + len(label)
	if fullLen > 255 || len(context) > 255 {
		return nil, errors.New("etiqueta HKDF demasiado larga")
	}
	info := make([]byte, 0, 2+1+fullLen+1+len(context))
	info = append(info, byte(length>>8), byte(length))
	info = append(info, byte(fullLen))
	info = append(info, prefix...)
	info = append(info, label...)
	info = append(info, byte(len(context)))
	info = append(info, context...)
	return hkdf.Expand(sha256.New, secret, string(info), length)
}

// DecryptQUICInitial decrypts a QUIC v1 Initial packet using the provided client DCID
// and direction (isServer=false for client Initial, isServer=true for server Initial).
// It does not mutate pkt.
func DecryptQUICInitial(pkt []byte, clientDCID []byte, isServer bool) (*QUICInitialPacket, error) {
	hdr, err := ParseQUICLongHeader(pkt)
	if err != nil {
		return nil, err
	}
	if hdr.Version != QUICVersion1 {
		return nil, fmt.Errorf("versión QUIC no soportada: 0x%08x", hdr.Version)
	}
	if hdr.PacketType != QUICLongPacketInitial {
		return nil, fmt.Errorf("el paquete QUIC no es Initial (tipo=%d)", hdr.PacketType)
	}
	if len(clientDCID) == 0 {
		clientDCID = hdr.DCID
	}

	clientKeys, serverKeys, err := DeriveQUICInitialKeys(clientDCID)
	if err != nil {
		return nil, err
	}
	keys := clientKeys
	if isServer {
		keys = serverKeys
	}
	return decryptQUICInitialWithKeys(pkt[:hdr.PacketEnd], hdr, keys)
}

func decryptQUICInitialWithKeys(pkt []byte, hdr *QUICLongHeader, keys QUICInitialKeys) (*QUICInitialPacket, error) {
	sampleOff := hdr.PacketNumberOffset + 4
	if sampleOff+16 > len(pkt) {
		return nil, errors.New("paquete Initial demasiado corto para muestra de protección de cabecera")
	}

	hpBlock, err := aes.NewCipher(keys.HP)
	if err != nil {
		return nil, err
	}
	var mask [16]byte
	hpBlock.Encrypt(mask[:], pkt[sampleOff:sampleOff+16])

	firstByte := pkt[0] ^ (mask[0] & 0x0f)
	pnLen := int(firstByte&0x03) + 1
	if hdr.PacketNumberOffset+pnLen+16 > len(pkt) {
		return nil, errors.New("paquete Initial truncado en número de paquete o etiqueta AEAD")
	}

	aad := make([]byte, hdr.PacketNumberOffset+pnLen)
	copy(aad, pkt[:hdr.PacketNumberOffset+pnLen])
	aad[0] = firstByte
	var pn uint64
	for i := 0; i < pnLen; i++ {
		b := pkt[hdr.PacketNumberOffset+i] ^ mask[1+i]
		aad[hdr.PacketNumberOffset+i] = b
		pn = (pn << 8) | uint64(b)
	}

	nonce := make([]byte, 12)
	copy(nonce, keys.IV)
	var pnBuf [8]byte
	binary.BigEndian.PutUint64(pnBuf[:], pn)
	for i := 0; i < 8; i++ {
		nonce[4+i] ^= pnBuf[i]
	}

	keyBlock, err := aes.NewCipher(keys.Key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(keyBlock)
	if err != nil {
		return nil, err
	}

	ciphertext := pkt[hdr.PacketNumberOffset+pnLen:]
	plaintext, err := aead.Open(nil, nonce, ciphertext, aad)
	if err != nil {
		return nil, fmt.Errorf("descifrado AES-128-GCM Initial fallido: %w", err)
	}

	unmaskedHdr := *hdr
	unmaskedHdr.FirstByte = firstByte
	return &QUICInitialPacket{
		Header:       unmaskedHdr,
		PacketNumber: pn,
		Payload:      plaintext,
	}, nil
}

// BuildQUICInitialPacket constructs, encrypts, and header-protects a QUIC v1 Initial packet.
// It pads the payload with PADDING frames if minDatagramLen > 0 so the full packet is at least
// minDatagramLen bytes long.
func BuildQUICInitialPacket(clientDCID, dcid, scid, token []byte, pn uint64, payload []byte, isServer bool, minDatagramLen int) ([]byte, error) {
	if len(dcid) > 20 || len(scid) > 20 {
		return nil, errors.New("connection ID QUIC excede 20 bytes")
	}
	if len(clientDCID) == 0 {
		clientDCID = dcid
	}
	clientKeys, serverKeys, err := DeriveQUICInitialKeys(clientDCID)
	if err != nil {
		return nil, err
	}
	keys := clientKeys
	if isServer {
		keys = serverKeys
	}

	// Use 2-byte packet number (supports 0..65535, plenty for Initial packets).
	const pnLen = 2
	firstByte := byte(0xc0 | (pnLen - 1))

	// Build header prefix up to Token.
	var prefix []byte
	prefix = append(prefix, firstByte)
	prefix = binary.BigEndian.AppendUint32(prefix, QUICVersion1)
	prefix = append(prefix, byte(len(dcid)))
	prefix = append(prefix, dcid...)
	prefix = append(prefix, byte(len(scid)))
	prefix = append(prefix, scid...)
	prefix, err = AppendQUICVarInt(prefix, uint64(len(token)))
	if err != nil {
		return nil, err
	}
	prefix = append(prefix, token...)

	// Ensure at least 4 bytes between pnOffset and sampleOffset+16 -> pnLen + len(padded) + 16 >= 20 -> len(padded) >= 4 - pnLen.
	padded := append([]byte(nil), payload...)
	minPayload := 4 - pnLen
	if len(padded) < minPayload {
		padded = append(padded, make([]byte, minPayload-len(padded))...)
	}

	// Calculate Length varint and pad if needed to reach minDatagramLen.
	if minDatagramLen > 0 {
		// Try 2-byte length varint (covers up to 16383 bytes).
		for {
			lenFieldVal := uint64(pnLen + len(padded) + 16)
			lenBytes, _ := AppendQUICVarInt(nil, lenFieldVal)
			totalLen := len(prefix) + len(lenBytes) + int(lenFieldVal)
			if totalLen >= minDatagramLen {
				break
			}
			padded = append(padded, make([]byte, minDatagramLen-totalLen)...)
		}
	}

	lenFieldVal := uint64(pnLen + len(padded) + 16)
	hdr, err := AppendQUICVarInt(prefix, lenFieldVal)
	if err != nil {
		return nil, err
	}
	pnOffset := len(hdr)
	hdr = append(hdr, byte(pn>>8), byte(pn))

	// Encrypt payload with AES-128-GCM.
	nonce := make([]byte, 12)
	copy(nonce, keys.IV)
	var pnBuf [8]byte
	binary.BigEndian.PutUint64(pnBuf[:], pn)
	for i := 0; i < 8; i++ {
		nonce[4+i] ^= pnBuf[i]
	}

	keyBlock, err := aes.NewCipher(keys.Key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(keyBlock)
	if err != nil {
		return nil, err
	}
	ciphertext := aead.Seal(nil, nonce, padded, hdr)

	pkt := make([]byte, 0, len(hdr)+len(ciphertext))
	pkt = append(pkt, hdr...)
	pkt = append(pkt, ciphertext...)

	// Apply header protection.
	sampleOff := pnOffset + 4
	hpBlock, err := aes.NewCipher(keys.HP)
	if err != nil {
		return nil, err
	}
	var mask [16]byte
	hpBlock.Encrypt(mask[:], pkt[sampleOff:sampleOff+16])
	pkt[0] ^= mask[0] & 0x0f
	for i := 0; i < pnLen; i++ {
		pkt[pnOffset+i] ^= mask[1+i]
	}

	return pkt, nil
}

// ParseQUICInitialFrames parses PADDING, PING, ACK (with or without ECN), and CRYPTO frames
// from a decrypted QUIC Initial payload. Unknown trailing frames are ignored without discarding
// CRYPTO frames already parsed.
func ParseQUICInitialFrames(payload []byte) ([]QUICCryptoFrame, error) {
	var frames []QUICCryptoFrame
	pos := 0
	for pos < len(payload) {
		ft, n, err := DecodeQUICVarInt(payload[pos:])
		if err != nil {
			return frames, fmt.Errorf("tipo de frame QUIC inválido: %w", err)
		}
		pos += n

		switch ft {
		case quicFramePadding, quicFramePing:
			continue

		case quicFrameACK, quicFrameACKECN:
			// Largest Acknowledged, ACK Delay, ACK Range Count, First ACK Range.
			var rangeCount uint64
			for i := 0; i < 4; i++ {
				v, k, err := DecodeQUICVarInt(payload[pos:])
				if err != nil {
					return frames, fmt.Errorf("frame ACK truncado: %w", err)
				}
				if i == 2 {
					rangeCount = v
				}
				pos += k
			}
			// Guard against malicious rangeCount exceeding remaining bytes (min 2 bytes per range).
			if rangeCount > uint64(len(payload)-pos)/2 {
				return frames, errors.New("frame ACK con demasiados rangos")
			}
			for i := uint64(0); i < rangeCount; i++ {
				_, k1, err := DecodeQUICVarInt(payload[pos:])
				if err != nil {
					return frames, fmt.Errorf("gap en frame ACK truncado: %w", err)
				}
				pos += k1
				_, k2, err := DecodeQUICVarInt(payload[pos:])
				if err != nil {
					return frames, fmt.Errorf("rango en frame ACK truncado: %w", err)
				}
				pos += k2
			}
			if ft == quicFrameACKECN {
				for i := 0; i < 3; i++ {
					_, k, err := DecodeQUICVarInt(payload[pos:])
					if err != nil {
						return frames, fmt.Errorf("contadores ECN en frame ACK truncados: %w", err)
					}
					pos += k
				}
			}

		case quicFrameCrypto:
			offset, k1, err := DecodeQUICVarInt(payload[pos:])
			if err != nil {
				return frames, fmt.Errorf("offset de frame CRYPTO truncado: %w", err)
			}
			pos += k1
			length, k2, err := DecodeQUICVarInt(payload[pos:])
			if err != nil {
				return frames, fmt.Errorf("longitud de frame CRYPTO truncada: %w", err)
			}
			pos += k2
			if length > uint64(len(payload)-pos) {
				return frames, errors.New("datos de frame CRYPTO truncados")
			}
			data := append([]byte(nil), payload[pos:pos+int(length)]...)
			pos += int(length)
			frames = append(frames, QUICCryptoFrame{
				Offset: offset,
				Data:   data,
			})

		case quicFrameConnClose, quicFrameConnCloseApp:
			// Error Code
			_, k, err := DecodeQUICVarInt(payload[pos:])
			if err != nil {
				return frames, nil
			}
			pos += k
			if ft == quicFrameConnClose {
				// Frame Type
				_, k, err = DecodeQUICVarInt(payload[pos:])
				if err != nil {
					return frames, nil
				}
				pos += k
			}
			reasonLen, k, err := DecodeQUICVarInt(payload[pos:])
			if err != nil || reasonLen > uint64(len(payload)-pos-k) {
				return frames, nil
			}
			pos += k + int(reasonLen)

		default:
			// Per design D1: ignore other frames; since their lengths are unknown in QUIC,
			// stop scanning the remainder of this packet and keep parsed CRYPTO frames.
			return frames, nil
		}
	}
	return frames, nil
}

// BuildQUICCryptoFrame encodes a single QUIC CRYPTO frame.
func BuildQUICCryptoFrame(offset uint64, data []byte) ([]byte, error) {
	out := []byte{byte(quicFrameCrypto)}
	var err error
	out, err = AppendQUICVarInt(out, offset)
	if err != nil {
		return nil, err
	}
	out, err = AppendQUICVarInt(out, uint64(len(data)))
	if err != nil {
		return nil, err
	}
	out = append(out, data...)
	return out, nil
}

type byteRange struct {
	start int
	end   int
}

// CryptoAssembler reassembles out-of-order QUIC CRYPTO frames up to a strict limit
// (default 16 KiB). If any frame exceeds the limit, the assembler discards its buffer
// and returns ErrCryptoLimitExceeded.
type CryptoAssembler struct {
	limit    int
	buf      []byte
	ranges   []byteRange
	exceeded bool
}

// NewCryptoAssembler creates a CryptoAssembler with the given byte limit (defaults to 16 KiB).
func NewCryptoAssembler(limit int) *CryptoAssembler {
	if limit <= 0 || limit > MaxCryptoAssemblerBytes {
		limit = MaxCryptoAssemblerBytes
	}
	return &CryptoAssembler{limit: limit}
}

// Add inserts a CRYPTO frame at offset. If offset+len(data) exceeds the configured limit,
// the internal buffer is discarded and ErrCryptoLimitExceeded is returned.
func (a *CryptoAssembler) Add(offset uint64, data []byte) error {
	if a.exceeded {
		return ErrCryptoLimitExceeded
	}
	if a.limit <= 0 {
		a.limit = MaxCryptoAssemblerBytes
	}
	if len(data) == 0 {
		return nil
	}
	limitU64 := uint64(a.limit)
	if offset > limitU64 || uint64(len(data)) > limitU64-offset {
		a.discard()
		return ErrCryptoLimitExceeded
	}

	start := int(offset)
	end := start + len(data)
	if end > len(a.buf) {
		grown := make([]byte, end)
		copy(grown, a.buf)
		a.buf = grown
	}
	copy(a.buf[start:end], data)
	a.ranges = mergeByteRanges(append(a.ranges, byteRange{start: start, end: end}))
	return nil
}

// Contiguous returns the longest contiguous prefix starting at offset 0 that has been received.
func (a *CryptoAssembler) Contiguous() []byte {
	if a.exceeded || len(a.ranges) == 0 || a.ranges[0].start != 0 {
		return nil
	}
	return a.buf[:a.ranges[0].end]
}

// Exceeded reports whether the assembler was discarded after exceeding its memory limit.
func (a *CryptoAssembler) Exceeded() bool {
	return a.exceeded
}

// Reset clears the assembler buffer and ranges.
func (a *CryptoAssembler) Reset() {
	a.buf = nil
	a.ranges = nil
	a.exceeded = false
}

func (a *CryptoAssembler) discard() {
	a.buf = nil
	a.ranges = nil
	a.exceeded = true
}

func mergeByteRanges(ranges []byteRange) []byteRange {
	if len(ranges) <= 1 {
		return ranges
	}
	sort.Slice(ranges, func(i, j int) bool {
		if ranges[i].start == ranges[j].start {
			return ranges[i].end < ranges[j].end
		}
		return ranges[i].start < ranges[j].start
	})
	merged := ranges[:1]
	for _, r := range ranges[1:] {
		last := &merged[len(merged)-1]
		if r.start <= last.end {
			if r.end > last.end {
				last.end = r.end
			}
		} else {
			merged = append(merged, r)
		}
	}
	return merged
}
