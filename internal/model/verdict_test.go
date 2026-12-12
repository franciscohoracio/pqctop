package model

import (
	"reflect"
	"strings"
	"testing"
)

func TestClassifyServer(t *testing.T) {
	tests := []struct {
		name           string
		probe          ProbeResult
		wantState      ServerState
		wantReasonPart string
	}{
		// TLS PQC groups
		{
			name:      "TLS 1.3 X25519MLKEM768 (0x11ec)",
			probe:     ProbeResult{Protocol: "tls", TLSVersion: TLSVersion13, CurveID: 0x11ec},
			wantState: ServerStatePQC,
		},
		{
			name:      "TLS 1.3 SecP256r1MLKEM768 (0x11eb)",
			probe:     ProbeResult{Protocol: "tls", TLSVersion: TLSVersion13, CurveID: 0x11eb},
			wantState: ServerStatePQC,
		},
		{
			name:      "TLS 1.3 SecP384r1MLKEM1024 (0x11ed)",
			probe:     ProbeResult{Protocol: "tls", TLSVersion: TLSVersion13, CurveID: 0x11ed},
			wantState: ServerStatePQC,
		},
		{
			name:      "TLS 1.3 MLKEM512 (0x0200)",
			probe:     ProbeResult{Protocol: "tls", TLSVersion: TLSVersion13, CurveID: 0x0200},
			wantState: ServerStatePQC,
		},
		{
			name:      "TLS 1.3 MLKEM768 (0x0201)",
			probe:     ProbeResult{Protocol: "tls", TLSVersion: TLSVersion13, CurveID: 0x0201},
			wantState: ServerStatePQC,
		},
		{
			name:      "TLS 1.3 MLKEM1024 (0x0202)",
			probe:     ProbeResult{Protocol: "tls", TLSVersion: TLSVersion13, CurveID: 0x0202},
			wantState: ServerStatePQC,
		},
		{
			name:      "TLS 1.3 X25519Kyber768Draft00 (0x6399)",
			probe:     ProbeResult{Protocol: "tls", TLSVersion: TLSVersion13, CurveID: 0x6399},
			wantState: ServerStatePQC,
		},
		// SSH PQC KEX
		{
			name: "SSH mlkem768x25519-sha256",
			probe: ProbeResult{
				Protocol:         "ssh",
				SSHKEXAlgorithms: []string{"mlkem768x25519-sha256", "curve25519-sha256"},
			},
			wantState: ServerStatePQC,
		},
		{
			name: "SSH sntrup761x25519-sha512",
			probe: ProbeResult{
				Protocol:         "ssh",
				SSHKEXAlgorithms: []string{"sntrup761x25519-sha512", "curve25519-sha256"},
			},
			wantState: ServerStatePQC,
		},
		{
			name: "SSH sntrup761x25519-sha512@openssh.com",
			probe: ProbeResult{
				Protocol:         "ssh",
				SSHKEXAlgorithms: []string{"sntrup761x25519-sha512@openssh.com", "curve25519-sha256"},
			},
			wantState: ServerStatePQC,
		},
		// Classic modern
		{
			name:      "TLS 1.3 classic X25519",
			probe:     ProbeResult{Protocol: "tls", TLSVersion: TLSVersion13, CurveID: 0x001d},
			wantState: ServerStateClasico,
		},
		{
			name: "SSH classic non-legacy KEX",
			probe: ProbeResult{
				Protocol:         "ssh",
				SSHKEXAlgorithms: []string{"curve25519-sha256", "diffie-hellman-group14-sha1"},
			},
			wantState: ServerStateClasico,
		},
		// Legacy
		{
			name:           "TLS 1.2 legacy",
			probe:          ProbeResult{Protocol: "tls", TLSVersion: TLSVersion12, CurveID: 0x001d},
			wantState:      ServerStateLegacy,
			wantReasonPart: "TLS 1.2",
		},
		{
			name:           "TLS 1.0 legacy",
			probe:          ProbeResult{Protocol: "tls", TLSVersion: TLSVersion10},
			wantState:      ServerStateLegacy,
			wantReasonPart: "TLS 1.2",
		},
		{
			name: "SSH legacy only group1 and group14 sha1",
			probe: ProbeResult{
				Protocol:         "ssh",
				SSHKEXAlgorithms: []string{"diffie-hellman-group1-sha1", "diffie-hellman-group14-sha1"},
			},
			wantState:      ServerStateLegacy,
			wantReasonPart: "SHA-1",
		},
		// Plaintext / excluded / not audited
		{
			name:      "Plaintext protocol",
			probe:     ProbeResult{Protocol: "plaintext", Port: 80},
			wantState: ServerStateTextoClaro,
		},
		{
			name:           "Excluded destination",
			probe:          ProbeResult{ServerState: ServerStateExcluido, Reason: "red privada"},
			wantState:      ServerStateExcluido,
			wantReasonPart: "red privada",
		},
		{
			name:           "Not audited port",
			probe:          ProbeResult{ServerState: ServerStateNoAuditado, Port: 9000},
			wantState:      ServerStateNoAuditado,
			wantReasonPart: "no auditado",
		},
		// Failed / unknown
		{
			name:           "Probe error",
			probe:          ProbeResult{Protocol: "tls", Error: "timeout"},
			wantState:      ServerStateDesconocido,
			wantReasonPart: "timeout",
		},
		{
			name:           "SNI rejected without hostname",
			probe:          ProbeResult{Protocol: "tls", SNIRequired: true, Reason: "rechazado sin SNI"},
			wantState:      ServerStateDesconocido,
			wantReasonPart: "sin SNI",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			gotState, gotReason := ClassifyServer(tc.probe)
			if gotState != tc.wantState {
				t.Errorf("ClassifyServer() state = %q, want %q (reason=%q)", gotState, tc.wantState, gotReason)
			}
			if tc.wantReasonPart != "" && !strings.Contains(gotReason, tc.wantReasonPart) {
				t.Errorf("ClassifyServer() reason = %q, want substring %q", gotReason, tc.wantReasonPart)
			}
		})
	}
}

func TestCombine(t *testing.T) {
	tests := []struct {
		name       string
		server     ServerState
		reason     string
		client     ClientSupport
		want       Verdict
		wantReason string
	}{
		{
			name:   "Ambos lados con PQC",
			server: ServerStatePQC,
			client: ClientSoporta,
			want:   VerdictProtegida,
		},
		{
			name:   "Cliente sin PQC frente a servidor con PQC",
			server: ServerStatePQC,
			client: ClientNoSoporta,
			want:   VerdictActualizaApp,
		},
		{
			name:   "Cliente desconocido frente a servidor con PQC",
			server: ServerStatePQC,
			client: ClientDesconocido,
			want:   VerdictServidorListo,
		},
		{
			name:   "Servidor clásico con cliente que soporta",
			server: ServerStateClasico,
			client: ClientSoporta,
			want:   VerdictSinPQCProveedor,
		},
		{
			name:   "Servidor clásico con cliente que no soporta",
			server: ServerStateClasico,
			client: ClientNoSoporta,
			want:   VerdictSinPQCProveedor,
		},
		{
			name:   "Servidor clásico con cliente desconocido",
			server: ServerStateClasico,
			client: ClientDesconocido,
			want:   VerdictSinPQCProveedor,
		},
		{
			name:   "Servidor legacy",
			server: ServerStateLegacy,
			client: ClientSoporta,
			want:   VerdictLegacy,
		},
		{
			name:   "Texto claro",
			server: ServerStateTextoClaro,
			client: ClientSoporta,
			want:   VerdictSinCifrar,
		},
		{
			name:       "Servidor desconocido conserva motivo",
			server:     ServerStateDesconocido,
			reason:     "error: timeout",
			client:     ClientSoporta,
			want:       VerdictIndeterminado,
			wantReason: "error: timeout",
		},
		{
			name:       "Servidor no auditado conserva motivo",
			server:     ServerStateNoAuditado,
			reason:     "puerto 9000 no auditado",
			client:     ClientDesconocido,
			want:       VerdictIndeterminado,
			wantReason: "puerto 9000 no auditado",
		},
		{
			name:       "Servidor excluido conserva motivo",
			server:     ServerStateExcluido,
			reason:     "red privada excluida",
			client:     ClientSoporta,
			want:       VerdictIndeterminado,
			wantReason: "red privada excluida",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := Combine(tc.server, tc.client); got != tc.want {
				t.Errorf("Combine(%q, %q) = %q, want %q", tc.server, tc.client, got, tc.want)
			}
			gotV, gotReason := CombineWithReason(tc.server, tc.reason, tc.client)
			if gotV != tc.want {
				t.Errorf("CombineWithReason() verdict = %q, want %q", gotV, tc.want)
			}
			if tc.wantReason != "" && gotReason != tc.wantReason {
				t.Errorf("CombineWithReason() reason = %q, want %q", gotReason, tc.wantReason)
			}
		})
	}
}

func TestWorstAndCounts(t *testing.T) {
	// Verify strict total order of severity.
	order := []Verdict{
		VerdictSinCifrar,
		VerdictLegacy,
		VerdictActualizaApp,
		VerdictSinPQCProveedor,
		VerdictServidorListo,
		VerdictProtegida,
		VerdictIndeterminado,
	}
	for i := 0; i < len(order)-1; i++ {
		if Severity(order[i]) >= Severity(order[i+1]) {
			t.Errorf("expected %q to be more severe than %q", order[i], order[i+1])
		}
		if got := Worst(order[i+1], order[i]); got != order[i] {
			t.Errorf("Worst(%q, %q) = %q, want %q", order[i+1], order[i], got, order[i])
		}
	}

	// Spec scenario: App con destinos mixtos (3 protegida + 1 legacy).
	mixed := []Verdict{VerdictProtegida, VerdictProtegida, VerdictProtegida, VerdictLegacy}
	if got := Worst(mixed...); got != VerdictLegacy {
		t.Errorf("Worst(mixed) = %q, want %q", got, VerdictLegacy)
	}
	wantCounts := map[Verdict]int{
		VerdictProtegida: 3,
		VerdictLegacy:    1,
	}
	if gotCounts := CountVerdicts(mixed); !reflect.DeepEqual(gotCounts, wantCounts) {
		t.Errorf("CountVerdicts(mixed) = %v, want %v", gotCounts, wantCounts)
	}

	// Empty slice defaults to indeterminado.
	if got := Worst(); got != VerdictIndeterminado {
		t.Errorf("Worst() = %q, want %q", got, VerdictIndeterminado)
	}
}

func TestRecommendedActionAndHonestLanguage(t *testing.T) {
	tests := []struct {
		name         string
		verdict      Verdict
		appName      string
		minVersion   string
		reason       string
		wantSubstrs  []string
	}{
		{
			name:        "Recomendación de actualización con versión mínima",
			verdict:     VerdictActualizaApp,
			appName:     "Google Chrome",
			minVersion:  "131",
			wantSubstrs: []string{"Actualiza", "Google Chrome", "131"},
		},
		{
			name:        "Recomendación de actualización sin versión mínima",
			verdict:     VerdictActualizaApp,
			appName:     "mi-app",
			wantSubstrs: []string{"Actualiza", "mi-app"},
		},
		{
			name:        "Recomendación hacia el proveedor",
			verdict:     VerdictSinPQCProveedor,
			wantSubstrs: []string{"no soporta PQC", "proveedor"},
		},
		{
			name:        "Protegida usa lenguaje probable",
			verdict:     VerdictProtegida,
			wantSubstrs: []string{"probable"},
		},
		{
			name:        "Indeterminado incluye motivo",
			verdict:     VerdictIndeterminado,
			reason:      "timeout",
			wantSubstrs: []string{"timeout"},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			msg := RecommendedAction(tc.verdict, tc.appName, tc.minVersion, tc.reason)
			for _, sub := range tc.wantSubstrs {
				if !strings.Contains(strings.ToLower(msg), strings.ToLower(sub)) {
					t.Errorf("RecommendedAction() = %q, want substring %q", msg, sub)
				}
			}
		})
	}

	// Verify visible label for protegida explicitly states probable protection.
	label := VerdictProtegida.Label()
	if !strings.Contains(strings.ToLower(label), "probable") {
		t.Errorf("VerdictProtegida.Label() = %q, want it to indicate probable protection", label)
	}
}

func TestVerdictHelpersAndEdgeCases(t *testing.T) {
	// PQCTLSCurveName known and unknown.
	if name, ok := PQCTLSCurveName(CurveX25519MLKEM768); !ok || name != "X25519MLKEM768" {
		t.Errorf("PQCTLSCurveName(X25519MLKEM768) = (%q, %v)", name, ok)
	}
	if _, ok := PQCTLSCurveName(0x001d); ok {
		t.Errorf("expected classical curve 0x001d not to be PQC")
	}

	// Every Verdict.Label() branch including unknown fallback.
	labels := map[Verdict]string{
		VerdictProtegida:       "Protegida (probable)",
		VerdictActualizaApp:    "Actualiza la app",
		VerdictServidorListo:   "Servidor listo",
		VerdictSinPQCProveedor: "Sin PQC (proveedor)",
		VerdictLegacy:          "Protocolo obsoleto",
		VerdictSinCifrar:       "Sin cifrar",
		VerdictIndeterminado:   "Indeterminado",
		Verdict("custom"):      "custom",
	}
	for v, want := range labels {
		if got := v.Label(); got != want {
			t.Errorf("Verdict(%q).Label() = %q, want %q", v, got, want)
		}
	}

	// Additional ClassifyServer edge branches.
	extraProbes := []struct {
		name  string
		probe ProbeResult
		want  ServerState
	}{
		{"Explicit texto-claro state", ProbeResult{ServerState: ServerStateTextoClaro}, ServerStateTextoClaro},
		{"TLS missing version", ProbeResult{Protocol: "tls", TLSVersion: 0}, ServerStateDesconocido},
		{"SSH empty KEX", ProbeResult{Protocol: "ssh"}, ServerStateDesconocido},
		{"Unknown protocol", ProbeResult{Protocol: "quic"}, ServerStateDesconocido},
	}
	for _, tc := range extraProbes {
		if got, _ := ClassifyServer(tc.probe); got != tc.want {
			t.Errorf("%s: ClassifyServer = %q, want %q", tc.name, got, tc.want)
		}
	}

	// Combine unknown server state + CombineWithReason default reasons.
	if got := Combine(ServerState("unknown"), ClientSoporta); got != VerdictIndeterminado {
		t.Errorf("Combine(unknown) = %q, want indeterminado", got)
	}
	if _, r := CombineWithReason(ServerStateNoAuditado, "", ClientDesconocido); r != "puerto no auditado" {
		t.Errorf("CombineWithReason(no-auditado) reason = %q", r)
	}
	if _, r := CombineWithReason(ServerStateExcluido, "", ClientDesconocido); r != "excluido" {
		t.Errorf("CombineWithReason(excluido) reason = %q", r)
	}
	if _, r := CombineWithReason(ServerStateDesconocido, "", ClientDesconocido); r != "sin datos del servidor" {
		t.Errorf("CombineWithReason(desconocido) reason = %q", r)
	}

	// Severity unknown default.
	if got := Severity(Verdict("unknown")); got != 7 {
		t.Errorf("Severity(unknown) = %d, want 7", got)
	}

	// RecommendedAction remaining branches.
	for _, tc := range []struct {
		v    Verdict
		app  string
		min  string
		want string
	}{
		{VerdictActualizaApp, "", "", "Actualiza la aplicación"},
		{VerdictServidorListo, "", "", "soporta PQC"},
		{VerdictLegacy, "", "", "obsoletos"},
		{VerdictSinCifrar, "", "", "texto claro"},
		{VerdictIndeterminado, "", "", "No se pudo determinar"},
		{Verdict("other"), "", "", "No se pudo determinar"},
	} {
		if msg := RecommendedAction(tc.v, tc.app, tc.min, ""); !strings.Contains(msg, tc.want) {
			t.Errorf("RecommendedAction(%q) = %q, want substring %q", tc.v, msg, tc.want)
		}
	}
}
