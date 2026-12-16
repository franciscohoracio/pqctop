package model

import (
	"fmt"
	"strings"
)

// TLS version constants matching crypto/tls without requiring callers to import it.
const (
	TLSVersion10 uint16 = 0x0301
	TLSVersion11 uint16 = 0x0302
	TLSVersion12 uint16 = 0x0303
	TLSVersion13 uint16 = 0x0304
)

// Known TLS PQC and hybrid key exchange group IDs (IANA / draft codepoints).
const (
	CurveMLKEM512             uint16 = 0x0200
	CurveMLKEM768             uint16 = 0x0201
	CurveMLKEM1024            uint16 = 0x0202
	CurveSecP256r1MLKEM768    uint16 = 0x11eb
	CurveX25519MLKEM768       uint16 = 0x11ec
	CurveSecP384r1MLKEM1024   uint16 = 0x11ed
	CurveX25519Kyber768Draft0 uint16 = 0x6399
)

var pqcTLSCurves = map[uint16]string{
	CurveMLKEM512:             "MLKEM512",
	CurveMLKEM768:             "MLKEM768",
	CurveMLKEM1024:            "MLKEM1024",
	CurveSecP256r1MLKEM768:    "SecP256r1MLKEM768",
	CurveX25519MLKEM768:       "X25519MLKEM768",
	CurveSecP384r1MLKEM1024:   "SecP384r1MLKEM1024",
	CurveX25519Kyber768Draft0: "X25519Kyber768Draft00",
}

var pqcTLSCurveNames = map[string]struct{}{
	"MLKEM512":              {},
	"MLKEM768":              {},
	"MLKEM1024":             {},
	"SecP256r1MLKEM768":     {},
	"X25519MLKEM768":        {},
	"SecP384r1MLKEM1024":    {},
	"X25519Kyber768Draft00": {},
}

var pqcSSHKEX = map[string]struct{}{
	"mlkem768x25519-sha256":              {},
	"sntrup761x25519-sha512":             {},
	"sntrup761x25519-sha512@openssh.com": {},
}

var legacySSHKEX = map[string]struct{}{
	"diffie-hellman-group1-sha1":  {},
	"diffie-hellman-group14-sha1": {},
}

// IsPQCTLSCurve reports whether the TLS named group ID is post-quantum or hybrid PQC.
func IsPQCTLSCurve(id uint16) bool {
	_, ok := pqcTLSCurves[id]
	return ok
}

// IsPQCTLSGroupName reports whether a TLS group name refers to a post-quantum or hybrid group.
func IsPQCTLSGroupName(name string) bool {
	_, ok := pqcTLSCurveNames[strings.TrimSpace(name)]
	return ok
}

// PQCTLSCurveName returns the human-readable name for a PQC TLS group ID, if known.
func PQCTLSCurveName(id uint16) (string, bool) {
	name, ok := pqcTLSCurves[id]
	return name, ok
}

// IsPQCSSHKEX reports whether an SSH KEX algorithm provides post-quantum key exchange.
func IsPQCSSHKEX(alg string) bool {
	_, ok := pqcSSHKEX[alg]
	return ok
}

// IsLegacySSHKEX reports whether an SSH KEX algorithm is legacy (SHA-1).
func IsLegacySSHKEX(alg string) bool {
	_, ok := legacySSHKEX[alg]
	return ok
}

// ClassifyServer classifies a destination's ServerState and optional reason from a ProbeResult.
func ClassifyServer(p ProbeResult) (ServerState, string) {
	switch p.ServerState {
	case ServerStateExcluido:
		return ServerStateExcluido, fallbackReason(p.Reason, "excluido por configuración")
	case ServerStateNoAuditado:
		return ServerStateNoAuditado, fallbackReason(p.Reason, "puerto no auditado")
	case ServerStateTextoClaro:
		return ServerStateTextoClaro, fallbackReason(p.Reason, "protocolo en texto claro")
	}

	proto := strings.ToLower(strings.TrimSpace(p.Protocol))
	if proto == "plaintext" || proto == "texto-claro" {
		return ServerStateTextoClaro, fallbackReason(p.Reason, "protocolo en texto claro")
	}

	if p.Error != "" {
		return ServerStateDesconocido, fallbackReason(p.Reason, p.Error)
	}
	if p.SNIRequired {
		return ServerStateDesconocido, fallbackReason(p.Reason, "el servidor rechazó el sondeo sin SNI")
	}

	switch proto {
	case "tls":
		if p.TLSVersion == 0 {
			return ServerStateDesconocido, fallbackReason(p.Reason, "sin datos de handshake TLS")
		}
		if p.TLSVersion <= TLSVersion12 {
			return ServerStateLegacy, "solo acepta TLS 1.2 o inferior"
		}
		if IsPQCTLSCurve(p.CurveID) {
			return ServerStatePQC, ""
		}
		return ServerStateClasico, ""

	case "ssh":
		if len(p.SSHKEXAlgorithms) == 0 {
			return ServerStateDesconocido, fallbackReason(p.Reason, "sin algoritmos KEX SSH anunciados")
		}
		hasNonLegacy := false
		for _, alg := range p.SSHKEXAlgorithms {
			if IsPQCSSHKEX(alg) {
				return ServerStatePQC, ""
			}
			if !IsLegacySSHKEX(alg) {
				hasNonLegacy = true
			}
		}
		if !hasNonLegacy {
			return ServerStateLegacy, "solo anuncia algoritmos KEX SSH obsoletos (SHA-1)"
		}
		return ServerStateClasico, ""

	default:
		return ServerStateDesconocido, fallbackReason(p.Reason, "sin datos del servidor")
	}
}

func fallbackReason(primary, fallback string) string {
	if strings.TrimSpace(primary) != "" {
		return primary
	}
	return fallback
}

// Combine combines a classified ServerState with a ClientSupport estimate into a Verdict.
func Combine(server ServerState, client ClientSupport) Verdict {
	switch server {
	case ServerStatePQC:
		switch client {
		case ClientSoporta:
			return VerdictProtegida
		case ClientNoSoporta:
			return VerdictActualizaApp
		default:
			return VerdictServidorListo
		}
	case ServerStateClasico:
		return VerdictSinPQCProveedor
	case ServerStateLegacy:
		return VerdictLegacy
	case ServerStateTextoClaro:
		return VerdictSinCifrar
	case ServerStateDesconocido, ServerStateNoAuditado, ServerStateExcluido:
		return VerdictIndeterminado
	default:
		return VerdictIndeterminado
	}
}

// CombineWithReason combines server and client state and preserves the reason when the verdict is indeterminado.
func CombineWithReason(server ServerState, reason string, client ClientSupport) (Verdict, string) {
	v := Combine(server, client)
	if v != VerdictIndeterminado {
		return v, ""
	}
	if strings.TrimSpace(reason) != "" {
		return v, reason
	}
	switch server {
	case ServerStateNoAuditado:
		return v, "puerto no auditado"
	case ServerStateExcluido:
		return v, "excluido"
	default:
		return v, "sin datos del servidor"
	}
}

// Decide computes the final Verdict, Evidence, and optional reason according to the
// ordered rules of pqc-verdict:
//   - If obs has a negotiated algorithm/version (EvidenceObservada):
//     1. TLS <= 1.2 or legacy SSH KEX -> legacy
//     2. Negotiated PQC group or SSH KEX -> protegida
//     3. Possible downgrade detected -> posible-downgrade
//     4. Client offered PQC -> sin-pqc-proveedor
//     5. Server is clasico -> sin-pqc-proveedor
//     6. Otherwise -> actualiza-app
//   - Otherwise (EvidenceEstimada): delegates to CombineWithReason.
func Decide(server ServerState, client ClientCapability, obs *Observation, probe *ProbeResult) (Verdict, Evidence, string) {
	probeReason := ""
	if probe != nil {
		probeReason = probe.Reason
	}

	if !obs.HasNegotiatedResult() {
		v, r := CombineWithReason(server, probeReason, client.Support)
		return v, EvidenceEstimada, r
	}

	// Rule 1: TLS <= 1.2 or legacy SSH KEX -> legacy.
	if (obs.TLSVersion > 0 && obs.TLSVersion <= TLSVersion12) || IsLegacySSHKEX(obs.SelectedKEX) {
		return VerdictLegacy, EvidenceObservada, ""
	}

	// Rule 2: Negotiated PQC group or SSH KEX -> protegida.
	if IsPQCTLSCurve(obs.SelectedGroupID) || IsPQCTLSGroupName(obs.SelectedGroup) || IsPQCSSHKEX(obs.SelectedKEX) {
		return VerdictProtegida, EvidenceObservada, ""
	}

	// Rule 3: Possible downgrade detection.
	if isPossibleDowngrade(obs, probe) {
		return VerdictPosibleDowngrade, EvidenceObservada, "se negoció un algoritmo clásico pese a que el sondeo confirma soporte PQC en el servidor"
	}

	// Rule 4: Client offered PQC -> sin-pqc-proveedor.
	if obs.ClientOfferedPQC {
		return VerdictSinPQCProveedor, EvidenceObservada, ""
	}

	// Rule 5: Server is clasico -> sin-pqc-proveedor.
	if server == ServerStateClasico || (probe != nil && probe.ServerState == ServerStateClasico) {
		return VerdictSinPQCProveedor, EvidenceObservada, ""
	}

	// Rule 6: Remainder -> actualiza-app.
	return VerdictActualizaApp, EvidenceObservada, ""
}

func isPossibleDowngrade(obs *Observation, probe *ProbeResult) bool {
	if obs == nil || probe == nil || probe.ServerState != ServerStatePQC {
		return false
	}
	// Negotiated algorithm must be classical (already ruled out PQC in rule 2, check defensively).
	if IsPQCTLSCurve(obs.SelectedGroupID) || IsPQCTLSGroupName(obs.SelectedGroup) || IsPQCSSHKEX(obs.SelectedKEX) {
		return false
	}
	// TLS/QUIC or SSH: client offered PQC, classical negotiated, active probe confirmed PQC.
	if obs.ClientOfferedPQC {
		return true
	}
	// SSH special rule: observed server KEXINIT does not announce PQC KEX, but active probe does.
	if len(obs.SSHServerKEX) > 0 {
		serverAnnouncedPQC := false
		for _, alg := range obs.SSHServerKEX {
			if IsPQCSSHKEX(alg) {
				serverAnnouncedPQC = true
				break
			}
		}
		if !serverAnnouncedPQC {
			return true
		}
	}
	return false
}

// Severity returns the ordering rank of a Verdict from most severe (0) to least severe (7).
func Severity(v Verdict) int {
	switch v {
	case VerdictSinCifrar:
		return 0
	case VerdictPosibleDowngrade:
		return 1
	case VerdictLegacy:
		return 2
	case VerdictActualizaApp:
		return 3
	case VerdictSinPQCProveedor:
		return 4
	case VerdictServidorListo:
		return 5
	case VerdictProtegida:
		return 6
	case VerdictIndeterminado:
		return 7
	default:
		return 8
	}
}

// Worst returns the most severe verdict according to the specification's severity order.
// Returns VerdictIndeterminado when no verdicts are provided.
func Worst(verdicts ...Verdict) Verdict {
	if len(verdicts) == 0 {
		return VerdictIndeterminado
	}
	worst := verdicts[0]
	worstRank := Severity(worst)
	for _, v := range verdicts[1:] {
		if r := Severity(v); r < worstRank {
			worst = v
			worstRank = r
		}
	}
	return worst
}

// CountVerdicts returns a frequency map of verdicts.
func CountVerdicts(verdicts []Verdict) map[Verdict]int {
	counts := make(map[Verdict]int)
	for _, v := range verdicts {
		counts[v]++
	}
	return counts
}

// IsWithoutPQC reports whether a verdict counts as a destination without PQC protection.
func IsWithoutPQC(v Verdict) bool {
	switch v {
	case VerdictSinPQCProveedor, VerdictLegacy, VerdictSinCifrar:
		return true
	default:
		return false
	}
}

// Indeterminate cause identifiers (pqc-verdict spec).
const (
	CausePendiente   = "pendiente"
	CauseExcluido    = "excluido"
	CauseNoAuditado  = "no-auditado"
	CauseFaltaNombre = "falta-nombre"
	CauseError       = "error"
)

// Finding owner identifiers (pqc-verdict spec).
const (
	OwnerUsuario   = "usuario"
	OwnerProveedor = "proveedor"
	OwnerVerificar = "verificar"
)

// IndeterminateCauseOf derives the single cause of an indeterminate verdict from its probe.
// The first matching rule wins: pending, excluded, not audited, missing SNI, error.
func IndeterminateCauseOf(probe *ProbeResult) string {
	if probe == nil || probe.Pending {
		return CausePendiente
	}
	switch probe.ServerState {
	case ServerStateExcluido:
		return CauseExcluido
	case ServerStateNoAuditado:
		return CauseNoAuditado
	}
	if probe.SNIRequired {
		return CauseFaltaNombre
	}
	return CauseError
}

// FindingOwner returns who is responsible for resolving a finding with the given verdict.
func FindingOwner(v Verdict) string {
	switch v {
	case VerdictActualizaApp, VerdictPosibleDowngrade, VerdictSinCifrar:
		return OwnerUsuario
	case VerdictSinPQCProveedor, VerdictLegacy:
		return OwnerProveedor
	case VerdictServidorListo, VerdictIndeterminado:
		return OwnerVerificar
	default:
		return OwnerVerificar
	}
}

// RecommendedAction returns an actionable Spanish message for an estimated verdict.
func RecommendedAction(verdict Verdict, appName, minVersion, reason string) string {
	return RecommendedActionWithEvidence(verdict, EvidenceEstimada, appName, minVersion, reason)
}

// RecommendedActionWithEvidence returns an actionable Spanish message for a verdict,
// reflecting whether protection was observed or estimated.
func RecommendedActionWithEvidence(verdict Verdict, evidence Evidence, appName, minVersion, reason string) string {
	return recommendedAction(verdict, evidence, appName, ClientCapability{MinVersion: minVersion}, "", reason)
}

// RecommendedActionForClient returns the actionable message for a verdict using the client
// capability (app version, runtime version) and optional indeterminate cause.
func RecommendedActionForClient(verdict Verdict, evidence Evidence, appName string, client ClientCapability, cause, reason string) string {
	return recommendedAction(verdict, evidence, appName, client, cause, reason)
}

func recommendedAction(verdict Verdict, evidence Evidence, appName string, client ClientCapability, cause, reason string) string {
	app := strings.TrimSpace(appName)
	minVer := strings.TrimSpace(client.MinVersion)
	runtime := strings.TrimSpace(client.Runtime)
	runtimeMin := strings.TrimSpace(client.RuntimeMinVersion)

	switch verdict {
	case VerdictProtegida:
		if evidence == EvidenceObservada {
			return "Protección confirmada mediante negociación PQC observada."
		}
		return "Protección probable contra harvest now, decrypt later (no se observa la negociación real)."
	case VerdictPosibleDowngrade:
		return "Se negoció un grupo clásico pese a que ambos lados soportan PQC; revisa proxies de inspección TLS, balanceadores con configuraciones heterogéneas o un posible ataque de downgrade en la red."
	case VerdictActualizaApp:
		target := "la aplicación"
		if app != "" {
			target = app
		}
		if runtime != "" && runtimeMin != "" {
			switch strings.ToLower(runtime) {
			case "go":
				return fmt.Sprintf("Actualiza %s a una versión compilada con Go %s o superior para aprovechar la PQC del servidor.", target, runtimeMin)
			case "electron":
				return fmt.Sprintf("Actualiza %s a una versión basada en Electron %s o superior para aprovechar la PQC del servidor.", target, runtimeMin)
			default:
				return fmt.Sprintf("Actualiza %s a una versión creada con %s %s o superior para aprovechar la PQC del servidor.", target, runtime, runtimeMin)
			}
		}
		if minVer != "" {
			return fmt.Sprintf("Actualiza %s a la versión %s o superior para aprovechar la PQC del servidor.", target, minVer)
		}
		return fmt.Sprintf("Actualiza %s a una versión con soporte PQC.", target)
	case VerdictServidorListo:
		if runtime != "" && runtimeMin != "" {
			switch strings.ToLower(runtime) {
			case "go":
				return fmt.Sprintf("El servidor soporta PQC, pero se desconoce si esta aplicación lo aprovecha; comprueba que esté compilada con Go %s o superior.", runtimeMin)
			case "electron":
				return fmt.Sprintf("El servidor soporta PQC, pero se desconoce si esta aplicación lo aprovecha; comprueba que esté basada en Electron %s o superior.", runtimeMin)
			}
		}
		if minVer != "" {
			return fmt.Sprintf("El servidor soporta PQC, pero se desconoce si esta aplicación lo aprovecha; comprueba que la versión sea %s o superior.", minVer)
		}
		return "El servidor soporta PQC, pero se desconoce si esta aplicación lo aprovecha; verifica si está actualizada."
	case VerdictSinPQCProveedor:
		return "El servidor aún no soporta PQC; la acción depende del proveedor."
	case VerdictLegacy:
		return "El servidor solo ofrece protocolos obsoletos; requiere actualización del proveedor o migración."
	case VerdictSinCifrar:
		return "Conexión en texto claro sin cifrado; migra a un protocolo cifrado si está disponible."
	case VerdictIndeterminado:
		base := "No se pudo determinar el estado PQC del destino."
		if strings.TrimSpace(reason) != "" {
			base = fmt.Sprintf("Estado indeterminado (%s).", reason)
		}
		if step := indeterminateNextStep(cause); step != "" {
			return base + " " + step
		}
		return base
	default:
		return "No se pudo determinar el estado PQC del destino."
	}
}

func indeterminateNextStep(cause string) string {
	switch cause {
	case CausePendiente:
		return "Espera a que termine el sondeo."
	case CauseExcluido:
		return "La exclusión la puso la configuración; no se propone sondearlo."
	case CauseNoAuditado:
		return "El puerto no se audita; puedes comprobarlo con la prueba manual."
	case CauseFaltaNombre:
		return "Indica el nombre del servicio para poder sondearlo."
	case CauseError:
		return "Espera al reintento automático o prueba con un nombre."
	default:
		return ""
	}
}
