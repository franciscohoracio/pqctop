package model

import "strings"

// QuantumSecurityInfo describes CycloneDX / NIST quantum security metadata for a
// key exchange group, SSH KEX algorithm, or signature algorithm.
type QuantumSecurityInfo struct {
	Primitive string // "kem", "key-agree", or "signature"
	NISTLevel *int   // nil when NIST level is undefined (e.g. sntrup761)
	IsPQC     bool
}

func intPtr(v int) *int {
	return &v
}

// AlgorithmQuantumInfo returns the cryptographic primitive, NIST quantum security level,
// and PQC status for a TLS named group or SSH KEX algorithm.
//   - Classical groups / KEX: level 0, primitive "key-agree"
//   - Hybrid ML-KEM-768 (X25519MLKEM768, SecP256r1MLKEM768, MLKEM768, mlkem768x25519-sha256, X25519Kyber768Draft00): level 3, primitive "kem"
//   - Hybrid ML-KEM-1024 (SecP384r1MLKEM1024, MLKEM1024): level 5, primitive "kem"
//   - ML-KEM-512: level 1, primitive "kem"
//   - sntrup761x25519-sha512 / @openssh.com: level nil (undefined), primitive "kem", IsPQC true
func AlgorithmQuantumInfo(name string) QuantumSecurityInfo {
	n := strings.TrimSpace(name)
	lower := strings.ToLower(n)

	switch lower {
	case "mlkem512":
		return QuantumSecurityInfo{Primitive: "kem", NISTLevel: intPtr(1), IsPQC: true}
	case "x25519mlkem768", "secp256r1mlkem768", "mlkem768", "x25519kyber768draft00", "mlkem768x25519-sha256":
		return QuantumSecurityInfo{Primitive: "kem", NISTLevel: intPtr(3), IsPQC: true}
	case "secp384r1mlkem1024", "mlkem1024":
		return QuantumSecurityInfo{Primitive: "kem", NISTLevel: intPtr(5), IsPQC: true}
	case "sntrup761x25519-sha512", "sntrup761x25519-sha512@openssh.com":
		return QuantumSecurityInfo{Primitive: "kem", NISTLevel: nil, IsPQC: true}
	}

	// Default for classical TLS named groups and SSH KEX algorithms.
	return QuantumSecurityInfo{Primitive: "key-agree", NISTLevel: intPtr(0), IsPQC: false}
}

// SignatureQuantumInfo returns the CycloneDX quantum security metadata for a certificate
// signature algorithm (RSA, ECDSA, Ed25519 -> level 0, primitive "signature").
func SignatureQuantumInfo(sigAlg string) QuantumSecurityInfo {
	lower := strings.ToLower(strings.TrimSpace(sigAlg))
	if strings.Contains(lower, "ml-dsa") || strings.Contains(lower, "mldsa") || strings.Contains(lower, "slh-dsa") {
		return QuantumSecurityInfo{Primitive: "signature", NISTLevel: nil, IsPQC: true}
	}
	return QuantumSecurityInfo{Primitive: "signature", NISTLevel: intPtr(0), IsPQC: false}
}
