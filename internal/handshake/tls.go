package handshake

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"

	"pqc-monitor/internal/model"
)

const (
	// MaxTLSHandshakeBytes caps a single reassembled TLS handshake message (16 KiB).
	MaxTLSHandshakeBytes = 16 * 1024

	tlsRecordTypeHandshake = 0x16
	tlsHandshakeClientHello = 0x01
	tlsHandshakeServerHello = 0x02

	tlsExtServerName            uint16 = 0x0000
	tlsExtSupportedGroups       uint16 = 0x000a
	tlsExtSupportedVersions     uint16 = 0x002b
	tlsExtKeyShare              uint16 = 0x0033
	tlsExtEncryptedClientHello  uint16 = 0xfe0d
)

// helloRetryRequestRandom is the special 32-byte random value defined in RFC 8446 §4.1.3
// that identifies a HelloRetryRequest message.
var helloRetryRequestRandom = [32]byte{
	0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11,
	0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
	0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e,
	0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
}

// ErrIncompleteHandshake indicates that more bytes are required to finish parsing
// the TLS record or handshake message.
var ErrIncompleteHandshake = errors.New("handshake TLS incompleto")

// ClientHelloInfo holds metadata extracted from a TLS ClientHello message.
type ClientHelloInfo struct {
	Version          uint16
	LegacyVersion    uint16
	SupportedGroups  []uint16
	KeyShareGroups   []uint16
	SNI              string
	ECH              bool
	ClientOfferedPQC bool
}

// ServerHelloInfo holds metadata extracted from a TLS ServerHello or HelloRetryRequest message.
type ServerHelloInfo struct {
	Version             uint16
	LegacyVersion       uint16
	CipherSuite         uint16
	SelectedGroup       uint16
	IsHelloRetryRequest bool
}

// IsGREASE reports whether v is a TLS GREASE value (RFC 8701: 0x?a?a with identical nibbles).
func IsGREASE(v uint16) bool {
	return (v&0x0f0f) == 0x0a0a && (v>>8) == (v&0xff)
}

// TLSGroupName returns a human-readable name for a TLS named group ID.
func TLSGroupName(id uint16) string {
	if id == 0 {
		return ""
	}
	if name, ok := model.PQCTLSCurveName(id); ok {
		return name
	}
	switch id {
	case 0x0017:
		return "P-256"
	case 0x0018:
		return "P-384"
	case 0x0019:
		return "P-521"
	case 0x001d:
		return "X25519"
	case 0x001e:
		return "X448"
	case 0x0100:
		return "ffdhe2048"
	case 0x0101:
		return "ffdhe3072"
	case 0x0102:
		return "ffdhe4096"
	default:
		return fmt.Sprintf("0x%04x", id)
	}
}

// TLSVersionName returns a human-readable TLS version string.
func TLSVersionName(v uint16) string {
	switch v {
	case model.TLSVersion10:
		return "TLS 1.0"
	case model.TLSVersion11:
		return "TLS 1.1"
	case model.TLSVersion12:
		return "TLS 1.2"
	case model.TLSVersion13:
		return "TLS 1.3"
	case 0:
		return ""
	default:
		return fmt.Sprintf("0x%04x", v)
	}
}

// UnwrapTLSHandshakeRecords extracts concatenated TLS handshake record payloads
// from a TCP stream slice up to MaxTLSHandshakeBytes. If data does not begin with
// a TLS Handshake record (0x16 0x03), it returns data unchanged with consumed=len(data).
func UnwrapTLSHandshakeRecords(data []byte) (payload []byte, consumed int, err error) {
	if len(data) == 0 {
		return nil, 0, ErrIncompleteHandshake
	}
	if data[0] != tlsRecordTypeHandshake {
		return data, len(data), nil
	}
	if len(data) < 5 {
		return nil, 0, ErrIncompleteHandshake
	}
	if data[1] != 0x03 {
		return nil, 0, fmt.Errorf("versión de registro TLS no válida: 0x%02x%02x", data[1], data[2])
	}

	var out []byte
	pos := 0
	for pos < len(data) {
		if data[pos] != tlsRecordTypeHandshake {
			break
		}
		if len(data)-pos < 5 {
			if len(out) > 0 {
				break
			}
			return nil, 0, ErrIncompleteHandshake
		}
		if data[pos+1] != 0x03 {
			return nil, 0, fmt.Errorf("versión de registro TLS no válida: 0x%02x%02x", data[pos+1], data[pos+2])
		}
		recLen := int(binary.BigEndian.Uint16(data[pos+3 : pos+5]))
		if recLen == 0 {
			return nil, 0, errors.New("registro TLS vacío")
		}
		if len(out)+recLen > MaxTLSHandshakeBytes {
			return nil, 0, fmt.Errorf("handshake TLS excede el límite de %d bytes", MaxTLSHandshakeBytes)
		}
		if len(data)-(pos+5) < recLen {
			return nil, 0, ErrIncompleteHandshake
		}
		out = append(out, data[pos+5:pos+5+recLen]...)
		pos += 5 + recLen

		// Stop as soon as we have at least one complete handshake message.
		if len(out) >= 4 {
			msgLen := int(out[1])<<16 | int(out[2])<<8 | int(out[3])
			if msgLen > MaxTLSHandshakeBytes {
				return nil, 0, fmt.Errorf("mensaje handshake TLS excede el límite de %d bytes", MaxTLSHandshakeBytes)
			}
			if len(out) >= 4+msgLen {
				break
			}
		}
	}
	if len(out) < 4 {
		return nil, 0, ErrIncompleteHandshake
	}
	return out, pos, nil
}

// ParseClientHello parses a TLS ClientHello from either a raw TLS Handshake message
// (as carried in QUIC CRYPTO frames) or one or more TLS Handshake records (as carried in TCP).
func ParseClientHello(data []byte) (*ClientHelloInfo, error) {
	hs, _, err := UnwrapTLSHandshakeRecords(data)
	if err != nil {
		return nil, err
	}
	body, err := extractHandshakeBody(hs, tlsHandshakeClientHello)
	if err != nil {
		return nil, err
	}

	// ClientHello body:
	// legacy_version (2) + random (32) + legacy_session_id_len (1)
	if len(body) < 35 {
		return nil, errors.New("ClientHello truncado antes de session_id")
	}
	legacyVersion := binary.BigEndian.Uint16(body[0:2])
	pos := 34

	sessionIDLen := int(body[pos])
	pos++
	if len(body)-pos < sessionIDLen {
		return nil, errors.New("ClientHello truncado en session_id")
	}
	pos += sessionIDLen

	// cipher_suites
	if len(body)-pos < 2 {
		return nil, errors.New("ClientHello truncado antes de cipher_suites")
	}
	csLen := int(binary.BigEndian.Uint16(body[pos : pos+2]))
	pos += 2
	if csLen == 0 || csLen%2 != 0 || len(body)-pos < csLen {
		return nil, errors.New("ClientHello cipher_suites inválidos o truncados")
	}
	pos += csLen

	// legacy_compression_methods
	if len(body)-pos < 1 {
		return nil, errors.New("ClientHello truncado antes de compression_methods")
	}
	compLen := int(body[pos])
	pos++
	if compLen == 0 || len(body)-pos < compLen {
		return nil, errors.New("ClientHello compression_methods inválidos o truncados")
	}
	pos += compLen

	info := &ClientHelloInfo{
		Version:       legacyVersion,
		LegacyVersion: legacyVersion,
	}

	// Extensions are optional if no bytes remain.
	if pos == len(body) {
		return info, nil
	}
	if len(body)-pos < 2 {
		return nil, errors.New("ClientHello truncado en longitud de extensiones")
	}
	extTotalLen := int(binary.BigEndian.Uint16(body[pos : pos+2]))
	pos += 2
	if len(body)-pos < extTotalLen {
		return nil, errors.New("ClientHello truncado en bloque de extensiones")
	}
	extBuf := body[pos : pos+extTotalLen]

	for len(extBuf) > 0 {
		if len(extBuf) < 4 {
			return nil, errors.New("extensión de ClientHello truncada")
		}
		extType := binary.BigEndian.Uint16(extBuf[0:2])
		extLen := int(binary.BigEndian.Uint16(extBuf[2:4]))
		extBuf = extBuf[4:]
		if len(extBuf) < extLen {
			return nil, fmt.Errorf("extensión 0x%04x de ClientHello truncada", extType)
		}
		extData := extBuf[:extLen]
		extBuf = extBuf[extLen:]

		switch extType {
		case tlsExtServerName:
			sni, err := parseSNIExtension(extData)
			if err != nil {
				return nil, err
			}
			if sni != "" {
				info.SNI = sni
			}
		case tlsExtSupportedGroups:
			groups, err := parseSupportedGroupsExtension(extData)
			if err != nil {
				return nil, err
			}
			info.SupportedGroups = groups
		case tlsExtSupportedVersions:
			ver, err := parseClientSupportedVersions(extData)
			if err != nil {
				return nil, err
			}
			if ver != 0 {
				info.Version = ver
			}
		case tlsExtKeyShare:
			groups, err := parseClientKeyShareExtension(extData)
			if err != nil {
				return nil, err
			}
			info.KeyShareGroups = groups
		case tlsExtEncryptedClientHello:
			info.ECH = true
		}
	}

	for _, g := range info.SupportedGroups {
		if model.IsPQCTLSCurve(g) {
			info.ClientOfferedPQC = true
			break
		}
	}
	if !info.ClientOfferedPQC {
		for _, g := range info.KeyShareGroups {
			if model.IsPQCTLSCurve(g) {
				info.ClientOfferedPQC = true
				break
			}
		}
	}

	return info, nil
}

// ParseServerHello parses a TLS ServerHello or HelloRetryRequest from either a raw TLS
// Handshake message or one or more TLS Handshake records.
func ParseServerHello(data []byte) (*ServerHelloInfo, error) {
	hs, _, err := UnwrapTLSHandshakeRecords(data)
	if err != nil {
		return nil, err
	}
	body, err := extractHandshakeBody(hs, tlsHandshakeServerHello)
	if err != nil {
		return nil, err
	}

	// ServerHello body:
	// legacy_version (2) + random (32) + legacy_session_id_echo_len (1)
	if len(body) < 35 {
		return nil, errors.New("ServerHello truncado antes de session_id")
	}
	legacyVersion := binary.BigEndian.Uint16(body[0:2])
	isHRR := bytes.Equal(body[2:34], helloRetryRequestRandom[:])
	pos := 34

	sessionIDLen := int(body[pos])
	pos++
	if len(body)-pos < sessionIDLen {
		return nil, errors.New("ServerHello truncado en session_id")
	}
	pos += sessionIDLen

	// cipher_suite (2) + legacy_compression_method (1)
	if len(body)-pos < 3 {
		return nil, errors.New("ServerHello truncado en cipher_suite")
	}
	cipherSuite := binary.BigEndian.Uint16(body[pos : pos+2])
	pos += 3

	info := &ServerHelloInfo{
		Version:             legacyVersion,
		LegacyVersion:       legacyVersion,
		CipherSuite:         cipherSuite,
		IsHelloRetryRequest: isHRR,
	}

	// Extensions are optional in TLS 1.2 ServerHello.
	if pos == len(body) {
		return info, nil
	}
	if len(body)-pos < 2 {
		return nil, errors.New("ServerHello truncado en longitud de extensiones")
	}
	extTotalLen := int(binary.BigEndian.Uint16(body[pos : pos+2]))
	pos += 2
	if len(body)-pos < extTotalLen {
		return nil, errors.New("ServerHello truncado en bloque de extensiones")
	}
	extBuf := body[pos : pos+extTotalLen]

	for len(extBuf) > 0 {
		if len(extBuf) < 4 {
			return nil, errors.New("extensión de ServerHello truncada")
		}
		extType := binary.BigEndian.Uint16(extBuf[0:2])
		extLen := int(binary.BigEndian.Uint16(extBuf[2:4]))
		extBuf = extBuf[4:]
		if len(extBuf) < extLen {
			return nil, fmt.Errorf("extensión 0x%04x de ServerHello truncada", extType)
		}
		extData := extBuf[:extLen]
		extBuf = extBuf[extLen:]

		switch extType {
		case tlsExtSupportedVersions:
			if len(extData) != 2 {
				return nil, errors.New("extensión supported_versions de ServerHello inválida")
			}
			info.Version = binary.BigEndian.Uint16(extData[0:2])
		case tlsExtKeyShare:
			group, err := parseServerKeyShareExtension(extData, isHRR)
			if err != nil {
				return nil, err
			}
			info.SelectedGroup = group
		}
	}

	return info, nil
}

func extractHandshakeBody(hs []byte, wantType uint8) ([]byte, error) {
	if len(hs) < 4 {
		return nil, ErrIncompleteHandshake
	}
	if hs[0] != wantType {
		return nil, fmt.Errorf("tipo de handshake TLS inesperado 0x%02x (se esperaba 0x%02x)", hs[0], wantType)
	}
	msgLen := int(hs[1])<<16 | int(hs[2])<<8 | int(hs[3])
	if msgLen > MaxTLSHandshakeBytes {
		return nil, fmt.Errorf("mensaje handshake TLS excede el límite de %d bytes (%d)", MaxTLSHandshakeBytes, msgLen)
	}
	if len(hs)-4 < msgLen {
		return nil, ErrIncompleteHandshake
	}
	return hs[4 : 4+msgLen], nil
}

func parseSNIExtension(data []byte) (string, error) {
	if len(data) < 2 {
		return "", errors.New("extensión SNI truncada")
	}
	listLen := int(binary.BigEndian.Uint16(data[0:2]))
	data = data[2:]
	if len(data) < listLen {
		return "", errors.New("lista SNI truncada")
	}
	list := data[:listLen]
	for len(list) > 0 {
		if len(list) < 3 {
			return "", errors.New("entrada SNI truncada")
		}
		nameType := list[0]
		nameLen := int(binary.BigEndian.Uint16(list[1:3]))
		list = list[3:]
		if len(list) < nameLen {
			return "", errors.New("valor SNI truncado")
		}
		name := string(list[:nameLen])
		list = list[nameLen:]
		if nameType == 0 && name != "" {
			return name, nil
		}
	}
	return "", nil
}

func parseSupportedGroupsExtension(data []byte) ([]uint16, error) {
	if len(data) < 2 {
		return nil, errors.New("extensión supported_groups truncada")
	}
	listLen := int(binary.BigEndian.Uint16(data[0:2]))
	data = data[2:]
	if listLen%2 != 0 || len(data) < listLen {
		return nil, errors.New("lista supported_groups inválida o truncada")
	}
	groups := make([]uint16, 0, listLen/2)
	for i := 0; i < listLen; i += 2 {
		g := binary.BigEndian.Uint16(data[i : i+2])
		if !IsGREASE(g) {
			groups = append(groups, g)
		}
	}
	return groups, nil
}

func parseClientSupportedVersions(data []byte) (uint16, error) {
	if len(data) < 1 {
		return 0, errors.New("extensión supported_versions truncada")
	}
	listLen := int(data[0])
	data = data[1:]
	if listLen%2 != 0 || len(data) < listLen {
		return 0, errors.New("lista supported_versions inválida o truncada")
	}
	var maxVer uint16
	for i := 0; i < listLen; i += 2 {
		v := binary.BigEndian.Uint16(data[i : i+2])
		if IsGREASE(v) {
			continue
		}
		if v > maxVer {
			maxVer = v
		}
	}
	return maxVer, nil
}

func parseClientKeyShareExtension(data []byte) ([]uint16, error) {
	if len(data) < 2 {
		return nil, errors.New("extensión key_share de cliente truncada")
	}
	sharesLen := int(binary.BigEndian.Uint16(data[0:2]))
	data = data[2:]
	if len(data) < sharesLen {
		return nil, errors.New("lista key_share de cliente truncada")
	}
	buf := data[:sharesLen]
	var groups []uint16
	for len(buf) > 0 {
		if len(buf) < 4 {
			return nil, errors.New("entrada key_share de cliente truncada")
		}
		g := binary.BigEndian.Uint16(buf[0:2])
		keyLen := int(binary.BigEndian.Uint16(buf[2:4]))
		buf = buf[4:]
		if len(buf) < keyLen {
			return nil, errors.New("clave en key_share de cliente truncada")
		}
		buf = buf[keyLen:]
		if !IsGREASE(g) {
			groups = append(groups, g)
		}
	}
	return groups, nil
}

func parseServerKeyShareExtension(data []byte, isHRR bool) (uint16, error) {
	if isHRR {
		if len(data) != 2 {
			return 0, errors.New("extensión key_share de HelloRetryRequest inválida")
		}
		return binary.BigEndian.Uint16(data[0:2]), nil
	}
	if len(data) < 4 {
		return 0, errors.New("extensión key_share de ServerHello truncada")
	}
	g := binary.BigEndian.Uint16(data[0:2])
	keyLen := int(binary.BigEndian.Uint16(data[2:4]))
	if len(data)-4 < keyLen {
		return 0, errors.New("clave en key_share de ServerHello truncada")
	}
	return g, nil
}
