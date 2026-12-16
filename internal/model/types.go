package model

import "time"

// Transport identifiers for connections and probes.
const (
	TransportTCP  = "tcp"
	TransportQUIC = "quic"
)

// Evidence indicates whether a verdict is based on an observed handshake or an estimate.
type Evidence string

const (
	EvidenceObservada Evidence = "observada"
	EvidenceEstimada  Evidence = "estimada"
)

// CaptureState represents the runtime state of optional passive handshake capture.
type CaptureState string

const (
	CaptureStateDesactivada  CaptureState = "desactivada"
	CaptureStateActiva       CaptureState = "activa"
	CaptureStateNoDisponible CaptureState = "no-disponible"
)

// CaptureStatus exposes passive capture status and metrics in the session snapshot.
type CaptureStatus struct {
	State         CaptureState `json:"state"`
	Interfaces    []string     `json:"interfaces,omitempty"`
	Reason        string       `json:"reason,omitempty"`
	Instructions  string       `json:"instructions,omitempty"`
	PacketsPerSec float64      `json:"packets_per_sec,omitempty"`
	Dropped       uint64       `json:"dropped,omitempty"`
	CPUWarning    bool         `json:"cpu_warning,omitempty"`
	CPUWarningMsg string       `json:"cpu_warning_msg,omitempty"`
}

// PreflightCheckStatus represents the outcome of a single OS capture readiness check.
type PreflightCheckStatus string

const (
	PreflightStatusOK   PreflightCheckStatus = "ok"
	PreflightStatusWarn PreflightCheckStatus = "warn"
	PreflightStatusFail PreflightCheckStatus = "fail"
)

// PreflightCheck describes one read-only OS requirement check for passive handshake capture.
type PreflightCheck struct {
	ID     string               `json:"id"`
	Label  string               `json:"label"`
	Status PreflightCheckStatus `json:"status"`
	Detail string               `json:"detail"`
}

// RemediationStep provides an actionable, copyable step for granting capture permission.
type RemediationStep struct {
	Title   string `json:"title"`
	Detail  string `json:"detail"`
	Command string `json:"command,omitempty"`
	URL     string `json:"url,omitempty"`
}

// CapturePreflight holds the structured result of a read-only OS capture readiness check.
type CapturePreflight struct {
	OS         string            `json:"os"`
	Ready      bool              `json:"ready"`
	Summary    string            `json:"summary"`
	Checks     []PreflightCheck  `json:"checks"`
	Steps      []RemediationStep `json:"steps,omitempty"`
	Interfaces []string          `json:"interfaces,omitempty"`
}

// ServerState classifies the PQC posture of a remote destination.
type ServerState string

const (
	ServerStatePQC         ServerState = "pqc"
	ServerStateClasico     ServerState = "clasico"
	ServerStateLegacy      ServerState = "legacy"
	ServerStateTextoClaro  ServerState = "texto-claro"
	ServerStateDesconocido ServerState = "desconocido"
	ServerStateNoAuditado  ServerState = "no-auditado"
	ServerStateExcluido    ServerState = "excluido"
)

// Verdict combines ServerState, ClientCapability, and optional Observation into an actionable outcome.
type Verdict string

const (
	VerdictProtegida        Verdict = "protegida"
	VerdictPosibleDowngrade Verdict = "posible-downgrade"
	VerdictActualizaApp     Verdict = "actualiza-app"
	VerdictServidorListo    Verdict = "servidor-listo"
	VerdictSinPQCProveedor  Verdict = "sin-pqc-proveedor"
	VerdictLegacy           Verdict = "legacy"
	VerdictSinCifrar        Verdict = "sin-cifrar"
	VerdictIndeterminado    Verdict = "indeterminado"
)

// AllVerdicts returns the canonical list of valid verdict values in severity order.
func AllVerdicts() []Verdict {
	return []Verdict{
		VerdictSinCifrar,
		VerdictPosibleDowngrade,
		VerdictLegacy,
		VerdictActualizaApp,
		VerdictSinPQCProveedor,
		VerdictServidorListo,
		VerdictProtegida,
		VerdictIndeterminado,
	}
}

// IsValidVerdict reports whether v is a known verdict identifier.
func IsValidVerdict(v Verdict) bool {
	switch v {
	case VerdictProtegida,
		VerdictPosibleDowngrade,
		VerdictActualizaApp,
		VerdictServidorListo,
		VerdictSinPQCProveedor,
		VerdictLegacy,
		VerdictSinCifrar,
		VerdictIndeterminado:
		return true
	default:
		return false
	}
}

// Label returns a user-facing Spanish label that preserves honest framing for estimated verdicts.
func (v Verdict) Label() string {
	return v.LabelWithEvidence(EvidenceEstimada)
}

// LabelWithEvidence returns a user-facing Spanish label reflecting whether protection was
// confirmed via observed negotiation or estimated.
func (v Verdict) LabelWithEvidence(ev Evidence) string {
	switch v {
	case VerdictProtegida:
		if ev == EvidenceObservada {
			return "Protegida (confirmada)"
		}
		return "Protegida (probable)"
	case VerdictPosibleDowngrade:
		return "Posible downgrade"
	case VerdictActualizaApp:
		return "Actualiza la app"
	case VerdictServidorListo:
		return "Servidor listo"
	case VerdictSinPQCProveedor:
		return "Sin PQC (proveedor)"
	case VerdictLegacy:
		return "Protocolo obsoleto"
	case VerdictSinCifrar:
		return "Sin cifrar"
	case VerdictIndeterminado:
		return "Indeterminado"
	default:
		return string(v)
	}
}

// ClientSupport represents whether a local application supports PQC for a protocol.
type ClientSupport string

const (
	ClientSoporta     ClientSupport = "soporta"
	ClientNoSoporta   ClientSupport = "no soporta"
	ClientDesconocido ClientSupport = "desconocido"
)

// ClientConfidence represents confidence in the client capability estimation or observation.
type ClientConfidence string

const (
	ClientConfidenceObservada ClientConfidence = "observada"
	ClientConfidenceAlta      ClientConfidence = "alta"
	ClientConfidenceMedia     ClientConfidence = "media"
)

// ClientCapability holds the estimated or observed PQC capability of a local application.
type ClientCapability struct {
	Protocol          string           `json:"protocol,omitempty"`
	Support           ClientSupport    `json:"support"`
	Confidence        ClientConfidence `json:"confidence,omitempty"`
	Source            string           `json:"source"`
	SourceURL         string           `json:"source_url,omitempty"`
	AppName           string           `json:"app_name,omitempty"`
	Version           string           `json:"version,omitempty"`
	MinVersion        string           `json:"min_version,omitempty"`
	Runtime           string           `json:"runtime,omitempty"`
	RuntimeVersion    string           `json:"runtime_version,omitempty"`
	RuntimeMinVersion string           `json:"runtime_min_version,omitempty"`
	Algorithm         string           `json:"algorithm,omitempty"`
}

// NameSource describes how a destination hostname was obtained.
type NameSource string

const (
	NameSourceSNIObservado NameSource = "sni-observado"
	NameSourceDNSObservado NameSource = "dns-observado"
	NameSourceUsuario      NameSource = "usuario"
	NameSourceDNSCache     NameSource = "dns-cache"
	NameSourcePTR          NameSource = "ptr"
	NameSourceCertificado  NameSource = "certificado"
)

// NameConfidence describes the reliability of a resolved hostname.
type NameConfidence string

const (
	NameConfidenceAlta       NameConfidence = "alta"
	NameConfidenceAproximada NameConfidence = "aproximada"
)

// CertInfo holds leaf certificate details collected during a TLS probe.
type CertInfo struct {
	KeyAlgorithm       string    `json:"key_algorithm,omitempty"`
	KeySize            int       `json:"key_size,omitempty"`
	SignatureAlgorithm string    `json:"signature_algorithm,omitempty"`
	Issuer             string    `json:"issuer,omitempty"`
	Subject            string    `json:"subject,omitempty"`
	DNSNames           []string  `json:"dns_names,omitempty"`
	NotAfter           time.Time `json:"not_after,omitempty"`
	Valid              bool      `json:"valid"`
	VerifyError        string    `json:"verify_error,omitempty"`
	SHA256             string    `json:"sha256,omitempty"`
}

// Observation stores handshake metadata extracted by passive capture.
// It never contains encrypted application payloads or raw packet bytes.
type Observation struct {
	Transport        string    `json:"transport,omitempty"`
	Protocol         string    `json:"protocol,omitempty"`
	TLSVersion       uint16    `json:"tls_version,omitempty"`
	TLSVersionName   string    `json:"tls_version_name,omitempty"`
	OfferedGroups    []string  `json:"offered_groups,omitempty"`
	KeyShareGroups   []string  `json:"key_share_groups,omitempty"`
	ClientOfferedPQC bool      `json:"client_offered_pqc"`
	SelectedGroupID  uint16    `json:"selected_group_id,omitempty"`
	SelectedGroup    string    `json:"selected_group,omitempty"`
	SSHClientKEX     []string  `json:"ssh_client_kex,omitempty"`
	SSHServerKEX     []string  `json:"ssh_server_kex,omitempty"`
	SelectedKEX      string    `json:"selected_kex,omitempty"`
	SSHBanner        string    `json:"ssh_banner,omitempty"`
	SNI              string    `json:"sni,omitempty"`
	ECH              bool      `json:"ech,omitempty"`
	Partial          bool      `json:"partial,omitempty"`
	ObservedAt       time.Time `json:"observed_at,omitempty"`
}

// HasNegotiatedResult reports whether this observation carries a negotiated group/KEX
// (or an observed TLS <= 1.2 ServerHello) sufficient for observed evidence.
func (o *Observation) HasNegotiatedResult() bool {
	if o == nil || o.Partial {
		return false
	}
	if o.SelectedGroupID != 0 || o.SelectedGroup != "" || o.SelectedKEX != "" {
		return true
	}
	if o.TLSVersion > 0 && o.TLSVersion <= TLSVersion12 {
		return true
	}
	return false
}

// ProbeResult captures the outcome of probing or classifying a destination.
type ProbeResult struct {
	Host        string      `json:"host"`
	Port        uint16      `json:"port"`
	Transport   string      `json:"transport,omitempty"`
	Protocol    string      `json:"protocol"`
	SNI         string      `json:"sni,omitempty"`
	ServerState ServerState `json:"server_state"`
	Reason      string      `json:"reason,omitempty"`

	// TLS probe details.
	TLSVersion     uint16    `json:"tls_version,omitempty"`
	TLSVersionName string    `json:"tls_version_name,omitempty"`
	CipherSuite    string    `json:"cipher_suite,omitempty"`
	CurveID        uint16    `json:"curve_id,omitempty"`
	CurveName      string    `json:"curve_name,omitempty"`
	Certificate    *CertInfo `json:"certificate,omitempty"`

	// SSH probe details.
	SSHBanner            string   `json:"ssh_banner,omitempty"`
	SSHKEXAlgorithms     []string `json:"ssh_kex_algorithms,omitempty"`
	SSHHostKeyAlgorithms []string `json:"ssh_host_key_algorithms,omitempty"`

	// Probe metadata.
	Error       string    `json:"error,omitempty"`
	SNIRequired bool      `json:"sni_required,omitempty"`
	ProbedAt    time.Time `json:"probed_at,omitempty"`
	Pending     bool      `json:"pending,omitempty"`
}

// AppliedProbeResult is a probe result associated with a session destination, including
// whether it was applied and why.
type AppliedProbeResult struct {
	ProbeResult
	Applied     bool   `json:"applied"`
	ApplyReason string `json:"apply_reason,omitempty"`
}

// Connection represents a deduplicated (app, host, port, transport) session observation.
type Connection struct {
	PID                int32            `json:"pid"`
	AppName            string           `json:"app_name"`
	Executable         string           `json:"executable,omitempty"`
	NoAccess           bool             `json:"no_access,omitempty"`
	Transport          string           `json:"transport,omitempty"`
	LocalPort          uint16           `json:"local_port,omitempty"`
	RemoteIP           string           `json:"remote_ip"`
	RemotePort         uint16           `json:"remote_port"`
	Hostname           string           `json:"hostname,omitempty"`
	NameSource         NameSource       `json:"name_source,omitempty"`
	NameConfidence     NameConfidence   `json:"name_confidence,omitempty"`
	ECHFront           bool             `json:"ech_front,omitempty"`
	Active             bool             `json:"active"`
	FirstSeen          time.Time        `json:"first_seen"`
	LastSeen           time.Time        `json:"last_seen"`
	Probe              *ProbeResult     `json:"probe,omitempty"`
	Observation        *Observation     `json:"observation,omitempty"`
	ObservedHandshakes int              `json:"observed_handshakes,omitempty"`
	Client             ClientCapability `json:"client"`
	Evidence           Evidence         `json:"evidence,omitempty"`
	Verdict            Verdict          `json:"verdict"`
	VerdictLabel       string           `json:"verdict_label,omitempty"`
	VerdictReason      string           `json:"verdict_reason,omitempty"`
	IndeterminateCause string           `json:"indeterminate_cause,omitempty"`
	Action             string           `json:"action,omitempty"`
}

// Finding describes an aggregated problem for an application for one verdict.
type Finding struct {
	Verdict          Verdict  `json:"verdict"`
	Count            int      `json:"count"`
	Destinations     []string `json:"destinations"`
	MoreDestinations int      `json:"more_destinations,omitempty"`
	Action           string   `json:"action"`
	Owner            string   `json:"owner"`
}

// AppSummary aggregates verdicts and counts for a single application.
type AppSummary struct {
	AppName          string           `json:"app_name"`
	Executable       string           `json:"executable,omitempty"`
	IsSystem         bool             `json:"is_system,omitempty"`
	Client           ClientCapability `json:"client"`
	DestinationCount int              `json:"destination_count"`
	WorstVerdict     Verdict          `json:"worst_verdict"`
	VerdictCounts    map[Verdict]int  `json:"verdict_counts"`
	Findings         []Finding        `json:"findings"`
	Action           string           `json:"action"`
}

// Summary contains top-level dashboard and report metrics.
type Summary struct {
	AppsSeen                      int            `json:"apps_seen"`
	TotalConnections              int            `json:"total_connections"`
	ProtectedConnections          int            `json:"protected_connections"`
	ConfirmedProtectedConnections int            `json:"confirmed_protected_connections"`
	ProtectedPercent              float64        `json:"protected_percent"`
	AppsToUpdate                  int            `json:"apps_to_update"`
	DestinationsWithoutPQC        int            `json:"destinations_without_pqc"`
	PossibleDowngradeConnections  int            `json:"possible_downgrade_connections"`
	IndeterminateConnections      int            `json:"indeterminate_connections"`
	IndeterminateByCause          map[string]int `json:"indeterminate_by_cause"`
	CoveragePercent               float64        `json:"coverage_percent"`
}

// Snapshot is the full JSON payload emitted by --json, /api/snapshot, and JSON export.
type Snapshot struct {
	GeneratedAt time.Time     `json:"generated_at"`
	Capture     CaptureStatus `json:"capture"`
	Provenance  Provenance    `json:"provenance"`
	Summary     Summary       `json:"summary"`
	Apps        []AppSummary  `json:"apps"`
	Connections []Connection  `json:"connections"`
}
