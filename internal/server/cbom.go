package server

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"pqc-monitor/internal/model"
)

// CBOMOptions customizes non-deterministic metadata fields (primarily for golden tests).
type CBOMOptions struct {
	ToolVersion  string
	Hostname     string
	SerialNumber string
	Timestamp    time.Time
	// Anonymize replaces the host name and the home directory of executable paths so the
	// CBOM can be shared outside the organization (design D5).
	Anonymize bool
}

// AnonymousHostname is the root component name used in anonymized CBOMs.
const AnonymousHostname = "equipo-anonimo"

// homeDirPattern matches the user home directory prefix on macOS, Linux and Windows.
var homeDirPattern = regexp.MustCompile(`^(?:/Users/[^/]+|/home/[^/]+|[A-Za-z]:\\Users\\[^\\]+)`)

// anonymizePath replaces a leading user home directory with "~".
func anonymizePath(p string) string {
	return homeDirPattern.ReplaceAllString(p, "~")
}

// anonymizeSnapshot returns a copy of snap whose executable paths have the home directory
// replaced, so that every value derived from them (properties and bom-refs) is anonymous.
func anonymizeSnapshot(snap model.Snapshot) model.Snapshot {
	out := snap
	out.Apps = make([]model.AppSummary, len(snap.Apps))
	for i, a := range snap.Apps {
		a.Executable = anonymizePath(a.Executable)
		out.Apps[i] = a
	}
	out.Connections = make([]model.Connection, len(snap.Connections))
	for i, c := range snap.Connections {
		c.Executable = anonymizePath(c.Executable)
		out.Connections[i] = c
	}
	return out
}

// provenanceProperties renders the session provenance as CycloneDX metadata properties.
func provenanceProperties(p model.Provenance) []cdxProperty {
	itoa := func(n int) string { return strconv.Itoa(n) }
	return []cdxProperty{
		{Name: "pqc-monitor:capture-ever-active", Value: strconv.FormatBool(p.Capture.EverActive)},
		{Name: "pqc-monitor:capture-active-seconds", Value: strconv.FormatInt(p.Capture.ActiveSeconds, 10)},
		{Name: "pqc-monitor:connections-observed", Value: itoa(p.Evidence.Observed)},
		{Name: "pqc-monitor:connections-estimated", Value: itoa(p.Evidence.Estimated)},
		{Name: "pqc-monitor:destinations-probed", Value: itoa(p.Probes.Probed)},
		{Name: "pqc-monitor:destinations-by-port", Value: itoa(p.Probes.ByPort)},
		{Name: "pqc-monitor:destinations-not-audited", Value: itoa(p.Probes.NotAudited)},
		{Name: "pqc-monitor:destinations-error", Value: itoa(p.Probes.Error)},
		{Name: "pqc-monitor:destinations-pending", Value: itoa(p.Probes.Pending)},
	}
}

type cdxBOM struct {
	Schema       string          `json:"$schema,omitempty"`
	BOMFormat    string          `json:"bomFormat"`
	SpecVersion  string          `json:"specVersion"`
	SerialNumber string          `json:"serialNumber"`
	Version      int             `json:"version"`
	Metadata     cdxMetadata     `json:"metadata"`
	Components   []cdxComponent  `json:"components"`
	Dependencies []cdxDependency `json:"dependencies"`
}

type cdxMetadata struct {
	Timestamp  string        `json:"timestamp"`
	Tools      *cdxTools     `json:"tools,omitempty"`
	Component  *cdxComponent `json:"component,omitempty"`
	Properties []cdxProperty `json:"properties,omitempty"`
}

type cdxTools struct {
	Components []cdxComponent `json:"components,omitempty"`
}

type cdxComponent struct {
	Type             string               `json:"type"`
	BOMRef           string               `json:"bom-ref,omitempty"`
	Name             string               `json:"name"`
	Version          string               `json:"version,omitempty"`
	CryptoProperties *cdxCryptoProperties `json:"cryptoProperties,omitempty"`
	Properties       []cdxProperty        `json:"properties,omitempty"`
}

type cdxCryptoProperties struct {
	AssetType             string                    `json:"assetType"`
	AlgorithmProperties   *cdxAlgorithmProperties   `json:"algorithmProperties,omitempty"`
	ProtocolProperties    *cdxProtocolProperties    `json:"protocolProperties,omitempty"`
	CertificateProperties *cdxCertificateProperties `json:"certificateProperties,omitempty"`
}

type cdxAlgorithmProperties struct {
	Primitive                string `json:"primitive,omitempty"`
	NISTQuantumSecurityLevel *int   `json:"nistQuantumSecurityLevel,omitempty"`
}

type cdxProtocolProperties struct {
	Type           string   `json:"type"`
	Version        string   `json:"version,omitempty"`
	CryptoRefArray []string `json:"cryptoRefArray,omitempty"`
}

type cdxCertificateProperties struct {
	SubjectName           string `json:"subjectName,omitempty"`
	IssuerName            string `json:"issuerName,omitempty"`
	NotValidAfter         string `json:"notValidAfter,omitempty"`
	SignatureAlgorithmRef string `json:"signatureAlgorithmRef,omitempty"`
}

type cdxProperty struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type cdxDependency struct {
	Ref       string   `json:"ref"`
	DependsOn []string `json:"dependsOn,omitempty"`
}

// ExportCBOM generates a CycloneDX 1.6 Cryptographic Bill of Materials (CBOM) JSON document
// from the session snapshot. Output is deterministic for the same snapshot except for
// serialNumber and metadata.timestamp.
func ExportCBOM(snap model.Snapshot) ([]byte, error) {
	return ExportCBOMWithOptions(snap, CBOMOptions{})
}

// ExportCBOMWithOptions generates a CycloneDX 1.6 CBOM with optional overrides for
// deterministic testing or version stamping.
func ExportCBOMWithOptions(snap model.Snapshot, opts CBOMOptions) ([]byte, error) {
	toolVer := strings.TrimSpace(opts.ToolVersion)
	if toolVer == "" {
		toolVer = "dev"
	}
	hostName := strings.TrimSpace(opts.Hostname)
	if opts.Anonymize {
		hostName = AnonymousHostname
		snap = anonymizeSnapshot(snap)
	}
	if hostName == "" {
		if h, err := os.Hostname(); err == nil && strings.TrimSpace(h) != "" {
			hostName = h
		} else {
			hostName = "localhost"
		}
	}
	serial := strings.TrimSpace(opts.SerialNumber)
	if serial == "" {
		serial = "urn:uuid:" + newUUIDv4()
	}
	ts := opts.Timestamp
	if ts.IsZero() {
		ts = time.Now().UTC()
	}

	compByRef := make(map[string]cdxComponent)
	depSets := make(map[string]map[string]struct{})
	addDep := func(from, to string) {
		if from == "" || to == "" {
			return
		}
		if depSets[from] == nil {
			depSets[from] = make(map[string]struct{})
		}
		depSets[from][to] = struct{}{}
	}

	ensureAlg := func(algName string, isSignature bool) string {
		clean := strings.TrimSpace(algName)
		if clean == "" {
			return ""
		}
		ref := "alg:" + clean
		if _, exists := compByRef[ref]; exists {
			return ref
		}
		var qInfo model.QuantumSecurityInfo
		if isSignature {
			qInfo = model.SignatureQuantumInfo(clean)
		} else {
			qInfo = model.AlgorithmQuantumInfo(clean)
		}
		var props []cdxProperty
		if qInfo.IsPQC {
			props = append(props, cdxProperty{Name: "pqc-monitor:pqc", Value: "true"})
		}
		compByRef[ref] = cdxComponent{
			Type:   "cryptographic-asset",
			BOMRef: ref,
			Name:   clean,
			CryptoProperties: &cdxCryptoProperties{
				AssetType: "algorithm",
				AlgorithmProperties: &cdxAlgorithmProperties{
					Primitive:                qInfo.Primitive,
					NISTQuantumSecurityLevel: qInfo.NISTLevel,
				},
			},
			Properties: props,
		}
		return ref
	}

	ensureCert := func(cert *model.CertInfo, fallbackName string) string {
		if cert == nil {
			return ""
		}
		fp := strings.ToLower(strings.TrimSpace(cert.SHA256))
		if fp == "" {
			h := sha256.Sum256([]byte(cert.Subject + "|" + cert.Issuer + "|" + cert.NotAfter.UTC().Format(time.RFC3339)))
			fp = hex.EncodeToString(h[:])
		}
		ref := "cert:" + fp
		if _, exists := compByRef[ref]; exists {
			return ref
		}
		sigRef := ensureAlg(cert.SignatureAlgorithm, true)
		certName := strings.TrimSpace(cert.Subject)
		if certName == "" {
			certName = fallbackName
		}
		notAfter := ""
		if !cert.NotAfter.IsZero() {
			notAfter = cert.NotAfter.UTC().Format(time.RFC3339)
		}
		compByRef[ref] = cdxComponent{
			Type:   "cryptographic-asset",
			BOMRef: ref,
			Name:   certName,
			CryptoProperties: &cdxCryptoProperties{
				AssetType: "certificate",
				CertificateProperties: &cdxCertificateProperties{
					SubjectName:           cert.Subject,
					IssuerName:            cert.Issuer,
					NotValidAfter:         notAfter,
					SignatureAlgorithmRef: sigRef,
				},
			},
		}
		if sigRef != "" {
			addDep(ref, sigRef)
		}
		return ref
	}

	// Track per-protocol crypto refs and properties across connections sharing the same protocol asset.
	type protoAgg struct {
		ref       string
		name      string
		protoType string
		version   string
		transport string
		verdict   model.Verdict
		evidence  model.Evidence
		cryptoRef map[string]struct{}
	}
	protos := make(map[string]*protoAgg)

	// Index app versions from snap.Apps.
	appVersions := make(map[string]string)
	appNames := make(map[string]string)
	for _, a := range snap.Apps {
		id := cbomAppID(a.Executable, a.AppName)
		if a.Client.Version != "" {
			appVersions[id] = a.Client.Version
		}
		if a.AppName != "" {
			appNames[id] = a.AppName
		}
	}

	for _, c := range snap.Connections {
		appKey := cbomAppID(c.Executable, c.AppName)
		appRef := cbomAppRef(appKey)
		if _, exists := compByRef[appRef]; !exists {
			displayName := c.AppName
			if c.Client.AppName != "" {
				displayName = c.Client.AppName
			} else if n := appNames[appKey]; n != "" {
				displayName = n
			}
			ver := c.Client.Version
			if ver == "" {
				ver = appVersions[appKey]
			}
			var props []cdxProperty
			if c.Executable != "" {
				props = append(props, cdxProperty{Name: "pqc-monitor:executable", Value: c.Executable})
			}
			compByRef[appRef] = cdxComponent{
				Type:       "application",
				BOMRef:     appRef,
				Name:       displayName,
				Version:    ver,
				Properties: props,
			}
		}

		protoType, protoVer, algNames := extractConnCrypto(c)
		if protoType == "" {
			continue
		}
		transport := c.Transport
		if transport == "" {
			transport = model.TransportTCP
		}
		host := c.RemoteIP
		if c.Hostname != "" {
			host = c.Hostname
		}
		protoRef := fmt.Sprintf("proto:%s:%s:%s:%s", transport, host, strconv.Itoa(int(c.RemotePort)), protoVer)
		ev := c.Evidence
		if ev == "" {
			ev = model.EvidenceEstimada
		}

		pa, exists := protos[protoRef]
		if !exists {
			pa = &protoAgg{
				ref:       protoRef,
				name:      fmt.Sprintf("%s:%d", host, c.RemotePort),
				protoType: protoType,
				version:   protoVer,
				transport: transport,
				verdict:   c.Verdict,
				evidence:  ev,
				cryptoRef: make(map[string]struct{}),
			}
			protos[protoRef] = pa
		} else {
			// Keep worst verdict and prefer observed evidence when merging identical endpoints.
			if model.Severity(c.Verdict) < model.Severity(pa.verdict) {
				pa.verdict = c.Verdict
			}
			if ev == model.EvidenceObservada {
				pa.evidence = model.EvidenceObservada
			}
		}

		for _, alg := range algNames {
			if ref := ensureAlg(alg, false); ref != "" {
				pa.cryptoRef[ref] = struct{}{}
				addDep(protoRef, ref)
			}
		}
		if c.Probe != nil && c.Probe.Certificate != nil {
			if certRef := ensureCert(c.Probe.Certificate, host); certRef != "" {
				pa.cryptoRef[certRef] = struct{}{}
				addDep(protoRef, certRef)
			}
		}

		addDep(appRef, protoRef)
	}

	// Materialize protocol components.
	for _, pa := range protos {
		refs := sortedKeys(pa.cryptoRef)
		compByRef[pa.ref] = cdxComponent{
			Type:   "cryptographic-asset",
			BOMRef: pa.ref,
			Name:   pa.name,
			CryptoProperties: &cdxCryptoProperties{
				AssetType: "protocol",
				ProtocolProperties: &cdxProtocolProperties{
					Type:           pa.protoType,
					Version:        pa.version,
					CryptoRefArray: refs,
				},
			},
			Properties: []cdxProperty{
				{Name: "pqc-monitor:evidence", Value: string(pa.evidence)},
				{Name: "pqc-monitor:transport", Value: pa.transport},
				{Name: "pqc-monitor:verdict", Value: string(pa.verdict)},
			},
		}
	}

	// Sort all components deterministically by bom-ref.
	compRefs := make([]string, 0, len(compByRef))
	for ref := range compByRef {
		compRefs = append(compRefs, ref)
	}
	sort.Strings(compRefs)
	components := make([]cdxComponent, 0, len(compRefs))
	for _, ref := range compRefs {
		components = append(components, compByRef[ref])
	}

	// Sort all dependencies deterministically by ref.
	depRefs := make([]string, 0, len(depSets))
	for ref := range depSets {
		depRefs = append(depRefs, ref)
	}
	sort.Strings(depRefs)
	dependencies := make([]cdxDependency, 0, len(depRefs))
	for _, ref := range depRefs {
		dependencies = append(dependencies, cdxDependency{
			Ref:       ref,
			DependsOn: sortedKeys(depSets[ref]),
		})
	}

	metaProps := provenanceProperties(snap.Provenance)
	if opts.Anonymize {
		metaProps = append(metaProps, cdxProperty{Name: "pqc-monitor:anonymized", Value: "true"})
	}

	doc := cdxBOM{
		Schema:       "http://cyclonedx.org/schema/bom-1.6.schema.json",
		BOMFormat:    "CycloneDX",
		SpecVersion:  "1.6",
		SerialNumber: serial,
		Version:      1,
		Metadata: cdxMetadata{
			Timestamp: ts.UTC().Format(time.RFC3339),
			Tools: &cdxTools{
				Components: []cdxComponent{
					{
						Type:    "application",
						Name:    "pqc-monitor",
						Version: toolVer,
					},
				},
			},
			Component: &cdxComponent{
				Type:   "device",
				BOMRef: "host:local",
				Name:   hostName,
			},
			Properties: metaProps,
		},
		Components:   components,
		Dependencies: dependencies,
	}

	raw, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(raw, '\n'), nil
}

func extractConnCrypto(c model.Connection) (protoType, protoVersion string, algs []string) {
	algSet := make(map[string]struct{})
	addAlg := func(a string) {
		if a = strings.TrimSpace(a); a != "" {
			algSet[a] = struct{}{}
		}
	}

	// Prefer observed handshake metadata when available.
	if c.Observation != nil {
		switch strings.ToLower(c.Observation.Protocol) {
		case "ssh":
			protoType = "ssh"
			protoVersion = "2.0"
			addAlg(c.Observation.SelectedKEX)
		case "tls", "quic":
			protoType = "tls"
			protoVersion = shortTLSVersion(c.Observation.TLSVersion, c.Observation.TLSVersionName)
			addAlg(c.Observation.SelectedGroup)
		}
	}

	if c.Probe != nil {
		switch strings.ToLower(c.Probe.Protocol) {
		case "ssh":
			if protoType == "" {
				protoType = "ssh"
				protoVersion = "2.0"
			}
			if len(algSet) == 0 && len(c.Probe.SSHKEXAlgorithms) > 0 {
				addAlg(c.Probe.SSHKEXAlgorithms[0])
			}
		case "tls":
			if protoType == "" {
				protoType = "tls"
			}
			if protoVersion == "" {
				protoVersion = shortTLSVersion(c.Probe.TLSVersion, c.Probe.TLSVersionName)
			}
			if len(algSet) == 0 && c.Probe.CurveName != "" {
				addAlg(c.Probe.CurveName)
			}
		}
	}

	if protoType == "" && c.Transport == model.TransportQUIC {
		protoType = "tls"
		protoVersion = "1.3"
	}
	if protoType == "tls" && protoVersion == "" && c.Transport == model.TransportQUIC {
		protoVersion = "1.3"
	}

	return protoType, protoVersion, sortedKeys(algSet)
}

func shortTLSVersion(ver uint16, name string) string {
	switch ver {
	case model.TLSVersion13:
		return "1.3"
	case model.TLSVersion12:
		return "1.2"
	case model.TLSVersion11:
		return "1.1"
	case model.TLSVersion10:
		return "1.0"
	}
	trimmed := strings.TrimSpace(strings.TrimPrefix(strings.ToUpper(name), "TLS "))
	return trimmed
}

func cbomAppID(exe, name string) string {
	if strings.TrimSpace(exe) != "" {
		return exe
	}
	return name
}

func cbomAppRef(id string) string {
	sum := sha256.Sum256([]byte(id))
	return "app:" + hex.EncodeToString(sum[:])[:12]
}

func sortedKeys(m map[string]struct{}) []string {
	if len(m) == 0 {
		return nil
	}
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func newUUIDv4() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}
