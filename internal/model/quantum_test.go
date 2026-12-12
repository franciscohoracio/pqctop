package model

import "testing"

func TestAlgorithmQuantumInfo(t *testing.T) {
	intVal := func(v int) *int { return &v }
	tests := []struct {
		name      string
		alg       string
		wantPrim  string
		wantLevel *int
		wantPQC   bool
	}{
		{"X25519 clásico", "X25519", "key-agree", intVal(0), false},
		{"P-256 clásico", "P-256", "key-agree", intVal(0), false},
		{"SSH curve25519 clásico", "curve25519-sha256", "key-agree", intVal(0), false},
		{"TLS X25519MLKEM768", "X25519MLKEM768", "kem", intVal(3), true},
		{"TLS SecP256r1MLKEM768", "SecP256r1MLKEM768", "kem", intVal(3), true},
		{"TLS MLKEM768", "MLKEM768", "kem", intVal(3), true},
		{"SSH mlkem768x25519-sha256", "mlkem768x25519-sha256", "kem", intVal(3), true},
		{"TLS SecP384r1MLKEM1024", "SecP384r1MLKEM1024", "kem", intVal(5), true},
		{"TLS MLKEM1024", "MLKEM1024", "kem", intVal(5), true},
		{"SSH sntrup761 sin nivel NIST", "sntrup761x25519-sha512", "kem", nil, true},
		{"SSH sntrup761@openssh.com sin nivel NIST", "sntrup761x25519-sha512@openssh.com", "kem", nil, true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := AlgorithmQuantumInfo(tc.alg)
			if got.Primitive != tc.wantPrim {
				t.Errorf("Primitive = %q, want %q", got.Primitive, tc.wantPrim)
			}
			if got.IsPQC != tc.wantPQC {
				t.Errorf("IsPQC = %v, want %v", got.IsPQC, tc.wantPQC)
			}
			if tc.wantLevel == nil {
				if got.NISTLevel != nil {
					t.Errorf("NISTLevel = %d, want nil", *got.NISTLevel)
				}
			} else {
				if got.NISTLevel == nil || *got.NISTLevel != *tc.wantLevel {
					t.Errorf("NISTLevel = %v, want %d", got.NISTLevel, *tc.wantLevel)
				}
			}
		})
	}
}
