package model

import "time"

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

// Verdict combines ServerState and ClientCapability into an actionable outcome.
type Verdict string

const (
	VerdictProtegida       Verdict = "protegida"
	VerdictActualizaApp    Verdict = "actualiza-app"
	VerdictServidorListo   Verdict = "servidor-listo"
	VerdictSinPQCProveedor Verdict = "sin-pqc-proveedor"
	VerdictLegacy          Verdict = "legacy"
	VerdictSinCifrar       Verdict = "sin-cifrar"
	VerdictIndeterminado   Verdict = "indeterminado"
)

// Label returns a user-facing Spanish label that preserves honest framing.
func (v Verdict) Label() string {
	switch v {
	case VerdictProtegida:
		return "Protegida (probable)"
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

// ClientConfidence represents confidence in the client capability estimation.
type ClientConfidence string

const (
	ClientConfidenceAlta  ClientConfidence = "alta"
	ClientConfidenceMedia ClientConfidence = "media"
)

// ClientCapability holds the estimated PQC capability of a local application.
type ClientCapability struct {
	Protocol   string           `json:"protocol,omitempty"`
	Support    ClientSupport    `json:"support"`
	Confidence ClientConfidence `json:"confidence,omitempty"`
	Source     string           `json:"source"`
	SourceURL  string           `json:"source_url,omitempty"`
	AppName    string           `json:"app_name,omitempty"`
	Version    string           `json:"version,omitempty"`
	MinVersion string           `json:"min_version,omitempty"`
	Algorithm  string           `json:"algorithm,omitempty"`
}

// NameSource describes how a destination hostname was obtained.
type NameSource string

const (
	NameSourceDNSCache    NameSource = "dns-cache"
	NameSourcePTR         NameSource = "ptr"
	NameSourceCertificado NameSource = "certificado"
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
}

// ProbeResult captures the outcome of probing or classifying a destination.
type ProbeResult struct {
	Host        string      `json:"host"`
	Port        uint16      `json:"port"`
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

// Connection represents a deduplicated (app, host, port) session observation.
type Connection struct {
	PID            int32            `json:"pid"`
	AppName        string           `json:"app_name"`
	Executable     string           `json:"executable,omitempty"`
	NoAccess       bool             `json:"no_access,omitempty"`
	RemoteIP       string           `json:"remote_ip"`
	RemotePort     uint16           `json:"remote_port"`
	Hostname       string           `json:"hostname,omitempty"`
	NameSource     NameSource       `json:"name_source,omitempty"`
	NameConfidence NameConfidence   `json:"name_confidence,omitempty"`
	Active         bool             `json:"active"`
	FirstSeen      time.Time        `json:"first_seen"`
	LastSeen       time.Time        `json:"last_seen"`
	Probe          *ProbeResult     `json:"probe,omitempty"`
	Client         ClientCapability `json:"client"`
	Verdict        Verdict          `json:"verdict"`
	VerdictLabel   string           `json:"verdict_label,omitempty"`
	VerdictReason  string           `json:"verdict_reason,omitempty"`
	Action         string           `json:"action,omitempty"`
}

// AppSummary aggregates verdicts and counts for a single application.
type AppSummary struct {
	AppName          string           `json:"app_name"`
	Executable       string           `json:"executable,omitempty"`
	Client           ClientCapability `json:"client"`
	DestinationCount int              `json:"destination_count"`
	WorstVerdict     Verdict          `json:"worst_verdict"`
	VerdictCounts    map[Verdict]int  `json:"verdict_counts"`
	Action           string           `json:"action"`
}

// Summary contains top-level dashboard and report metrics.
type Summary struct {
	AppsSeen                 int     `json:"apps_seen"`
	TotalConnections         int     `json:"total_connections"`
	ProtectedConnections     int     `json:"protected_connections"`
	ProtectedPercent         float64 `json:"protected_percent"`
	AppsToUpdate             int     `json:"apps_to_update"`
	DestinationsWithoutPQC   int     `json:"destinations_without_pqc"`
	IndeterminateConnections int     `json:"indeterminate_connections"`
	CoveragePercent          float64 `json:"coverage_percent"`
}

// Snapshot is the full JSON payload emitted by --json, /api/snapshot, and JSON export.
type Snapshot struct {
	GeneratedAt time.Time    `json:"generated_at"`
	Summary     Summary      `json:"summary"`
	Apps        []AppSummary `json:"apps"`
	Connections []Connection `json:"connections"`
}
