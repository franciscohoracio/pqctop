package model

import "time"

// MaxCapturePeriods bounds how many capture periods a session keeps in memory.
const MaxCapturePeriods = 50

// CapturePeriod is one interval during which passive capture was active.
type CapturePeriod struct {
	Start      time.Time  `json:"start"`
	End        *time.Time `json:"end,omitempty"` // nil while capture is still active
	Interfaces []string   `json:"interfaces,omitempty"`
}

// CaptureHistory records whether and when passive capture was active during the session,
// independently of the capture state at export time.
type CaptureHistory struct {
	EverActive            bool            `json:"ever_active"`
	ActiveSeconds         int64           `json:"active_seconds"`
	Periods               []CapturePeriod `json:"periods,omitempty"`
	LastUnavailableReason string          `json:"last_unavailable_reason,omitempty"`
}

// EvidenceCounts splits session connections by verdict evidence.
type EvidenceCounts struct {
	Observed  int `json:"observed"`
	Estimated int `json:"estimated"`
}

// ProbeOutcome classifies the server-side result available for a destination.
type ProbeOutcome string

const (
	ProbeOutcomeProbed     ProbeOutcome = "sondeado"
	ProbeOutcomeByPort     ProbeOutcome = "por-puerto"
	ProbeOutcomeNotAudited ProbeOutcome = "no-auditado"
	ProbeOutcomeError      ProbeOutcome = "error"
	ProbeOutcomePending    ProbeOutcome = "pendiente"
)

// probeOutcomeRank orders outcomes so that, when one destination has several connections
// with different results, the most problematic one is reported (design D2).
var probeOutcomeRank = map[ProbeOutcome]int{
	ProbeOutcomeProbed:     0,
	ProbeOutcomeByPort:     1,
	ProbeOutcomeNotAudited: 2,
	ProbeOutcomePending:    3,
	ProbeOutcomeError:      4,
}

// ProbeCounts counts distinct destinations (IP, port, transport) by probe outcome.
type ProbeCounts struct {
	Probed        int        `json:"probed"`
	ByPort        int        `json:"by_port"`
	NotAudited    int        `json:"not_audited"`
	Error         int        `json:"error"`
	Pending       int        `json:"pending"`
	OldestProbeAt *time.Time `json:"oldest_probe_at,omitempty"`
}

// Destinations returns the total number of distinct destinations counted.
func (p ProbeCounts) Destinations() int {
	return p.Probed + p.ByPort + p.NotAudited + p.Error + p.Pending
}

// Provenance declares where a snapshot's data comes from: passive capture history,
// observed vs estimated evidence, and server probe outcomes.
type Provenance struct {
	Capture  CaptureHistory `json:"capture"`
	Evidence EvidenceCounts `json:"evidence"`
	Probes   ProbeCounts    `json:"probes"`
}

// ClassifyProbe returns the probe outcome for a connection's server-side result.
func ClassifyProbe(p *ProbeResult) ProbeOutcome {
	if p == nil || p.Pending {
		return ProbeOutcomePending
	}
	if p.Error != "" {
		return ProbeOutcomeError
	}
	switch p.ServerState {
	case ServerStatePQC, ServerStateClasico, ServerStateLegacy:
		return ProbeOutcomeProbed
	case ServerStateTextoClaro, ServerStateExcluido:
		return ProbeOutcomeByPort
	case ServerStateNoAuditado:
		return ProbeOutcomeNotAudited
	case ServerStateDesconocido:
		return ProbeOutcomeError
	default:
		return ProbeOutcomePending
	}
}

// ComputeProvenance derives evidence and probe counts from the session connections and
// attaches the given capture history, closing the open period's duration at generatedAt.
func ComputeProvenance(conns []Connection, history CaptureHistory, closedActive time.Duration, generatedAt time.Time) Provenance {
	prov := Provenance{Capture: history}

	active := closedActive
	if n := len(history.Periods); n > 0 && history.Periods[n-1].End == nil {
		if d := generatedAt.Sub(history.Periods[n-1].Start); d > 0 {
			active += d
		}
	}
	prov.Capture.ActiveSeconds = int64(active / time.Second)

	type destKey struct {
		ip        string
		port      uint16
		transport string
	}
	outcomes := make(map[destKey]ProbeOutcome)
	var oldest time.Time

	for i := range conns {
		c := &conns[i]
		if c.Evidence == EvidenceObservada {
			prov.Evidence.Observed++
		} else {
			prov.Evidence.Estimated++
		}

		transport := c.Transport
		if transport == "" {
			transport = TransportTCP
		}
		k := destKey{ip: c.RemoteIP, port: c.RemotePort, transport: transport}
		out := ClassifyProbe(c.Probe)
		if prev, ok := outcomes[k]; !ok || probeOutcomeRank[out] > probeOutcomeRank[prev] {
			outcomes[k] = out
		}
		if (out == ProbeOutcomeProbed || out == ProbeOutcomeError) && !c.Probe.ProbedAt.IsZero() {
			if oldest.IsZero() || c.Probe.ProbedAt.Before(oldest) {
				oldest = c.Probe.ProbedAt
			}
		}
	}

	for _, out := range outcomes {
		switch out {
		case ProbeOutcomeProbed:
			prov.Probes.Probed++
		case ProbeOutcomeByPort:
			prov.Probes.ByPort++
		case ProbeOutcomeNotAudited:
			prov.Probes.NotAudited++
		case ProbeOutcomeError:
			prov.Probes.Error++
		default:
			prov.Probes.Pending++
		}
	}
	if !oldest.IsZero() {
		t := oldest.UTC()
		prov.Probes.OldestProbeAt = &t
	}
	return prov
}
