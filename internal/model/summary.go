package model

import (
	"sort"
	"strings"
)

// AggregateApps groups connections by application, computes each app's worst verdict
// and per-verdict counts, and sorts apps from most severe to least severe.
func AggregateApps(conns []Connection) []AppSummary {
	type appBucket struct {
		appName          string
		executable       string
		client           ClientCapability
		verdicts         []Verdict
		reasons          map[Verdict]string
		allProtConfirmed bool
		hasProt          bool
	}

	buckets := make(map[string]*appBucket)
	for _, c := range conns {
		key := c.Executable
		if key == "" {
			key = c.AppName
		}
		b, ok := buckets[key]
		if !ok {
			name := c.AppName
			if c.Client.AppName != "" {
				name = c.Client.AppName
			}
			b = &appBucket{
				appName:          name,
				executable:       c.Executable,
				client:           c.Client,
				reasons:          make(map[Verdict]string),
				allProtConfirmed: true,
			}
			buckets[key] = b
		} else {
			// Prefer observed or richer client capability if a later connection has one.
			if clientRank(c.Client) > clientRank(b.client) {
				b.client = c.Client
				if c.Client.AppName != "" {
					b.appName = c.Client.AppName
				}
			}
		}
		b.verdicts = append(b.verdicts, c.Verdict)
		if c.Verdict == VerdictProtegida {
			b.hasProt = true
			if c.Evidence != EvidenceObservada {
				b.allProtConfirmed = false
			}
		}
		if c.VerdictReason != "" && b.reasons[c.Verdict] == "" {
			b.reasons[c.Verdict] = c.VerdictReason
		}
	}

	apps := make([]AppSummary, 0, len(buckets))
	for _, b := range buckets {
		worst := Worst(b.verdicts...)
		ev := EvidenceEstimada
		if worst == VerdictProtegida && b.hasProt && b.allProtConfirmed {
			ev = EvidenceObservada
		}
		apps = append(apps, AppSummary{
			AppName:          b.appName,
			Executable:       b.executable,
			IsSystem:         IsSystemComponent(b.appName, b.executable),
			Client:           b.client,
			DestinationCount: len(b.verdicts),
			WorstVerdict:     worst,
			VerdictCounts:    CountVerdicts(b.verdicts),
			Action:           RecommendedActionWithEvidence(worst, ev, b.appName, b.client.MinVersion, b.reasons[worst]),
		})
	}

	sort.Slice(apps, func(i, j int) bool {
		si, sj := Severity(apps[i].WorstVerdict), Severity(apps[j].WorstVerdict)
		if si != sj {
			return si < sj
		}
		ni, nj := strings.ToLower(apps[i].AppName), strings.ToLower(apps[j].AppName)
		if ni != nj {
			return ni < nj
		}
		return apps[i].Executable < apps[j].Executable
	})

	return apps
}

func clientRank(c ClientCapability) int {
	if c.Support == "" || c.Support == ClientDesconocido {
		return 0
	}
	if c.Confidence == ClientConfidenceObservada {
		return 3
	}
	if c.Confidence == ClientConfidenceAlta {
		return 2
	}
	return 1
}

// ComputeSummary calculates the dashboard summary metrics from aggregated apps and connections.
// Only VerdictProtegida counts toward ProtectedConnections and ProtectedPercent.
func ComputeSummary(apps []AppSummary, conns []Connection) Summary {
	s := Summary{
		AppsSeen:         len(apps),
		TotalConnections: len(conns),
	}

	for _, app := range apps {
		if app.WorstVerdict == VerdictActualizaApp {
			s.AppsToUpdate++
		}
	}

	for _, c := range conns {
		switch c.Verdict {
		case VerdictProtegida:
			s.ProtectedConnections++
			if c.Evidence == EvidenceObservada {
				s.ConfirmedProtectedConnections++
			}
		case VerdictPosibleDowngrade:
			s.PossibleDowngradeConnections++
		case VerdictIndeterminado:
			s.IndeterminateConnections++
		}
		if IsWithoutPQC(c.Verdict) {
			s.DestinationsWithoutPQC++
		}
	}

	if s.TotalConnections > 0 {
		total := float64(s.TotalConnections)
		s.ProtectedPercent = float64(s.ProtectedConnections) * 100 / total
		s.CoveragePercent = float64(s.TotalConnections-s.IndeterminateConnections) * 100 / total
	}

	return s
}
