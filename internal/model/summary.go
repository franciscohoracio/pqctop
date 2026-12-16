package model

import (
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
)

// AggregateApps groups connections by application, computes each app's worst verdict
// and per-verdict counts, builds findings and composes the recommended action, and sorts
// apps from most severe to least severe.
func AggregateApps(conns []Connection) []AppSummary {
	type appBucket struct {
		appName          string
		executable       string
		client           ClientCapability
		verdicts         []Verdict
		reasons          map[Verdict]string
		causes           map[Verdict]string
		destinations     map[Verdict]map[string]struct{}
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
				causes:           make(map[Verdict]string),
				destinations:     make(map[Verdict]map[string]struct{}),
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
		if c.IndeterminateCause != "" && b.causes[c.Verdict] == "" {
			b.causes[c.Verdict] = c.IndeterminateCause
		}
		if b.destinations[c.Verdict] == nil {
			b.destinations[c.Verdict] = make(map[string]struct{})
		}
		host := c.RemoteIP
		if c.Hostname != "" {
			host = c.Hostname
		}
		b.destinations[c.Verdict][net.JoinHostPort(host, strconv.Itoa(int(c.RemotePort)))] = struct{}{}
	}

	apps := make([]AppSummary, 0, len(buckets))
	for _, b := range buckets {
		worst := Worst(b.verdicts...)
		ev := EvidenceEstimada
		if worst == VerdictProtegida && b.hasProt && b.allProtConfirmed {
			ev = EvidenceObservada
		}
		findings := make([]Finding, 0)
		for _, v := range AllVerdicts() {
			if v == VerdictProtegida {
				continue
			}
			count := 0
			for _, cv := range b.verdicts {
				if cv == v {
					count++
				}
			}
			if count == 0 {
				continue
			}
			dests := sortedSet(b.destinations[v])
			shown := dests
			more := 0
			if len(shown) > 3 {
				more = len(shown) - 3
				shown = shown[:3]
			}
			cause := ""
			if v == VerdictIndeterminado {
				cause = b.causes[v]
				if cause == "" {
					cause = CauseError
				}
			}
			findings = append(findings, Finding{
				Verdict:          v,
				Count:            count,
				Destinations:     shown,
				MoreDestinations: more,
				Action:           RecommendedActionForClient(v, EvidenceEstimada, b.appName, b.client, cause, b.reasons[v]),
				Owner:            FindingOwner(v),
			})
		}

		var action string
		if len(findings) == 0 {
			action = RecommendedActionForClient(worst, ev, b.appName, b.client, "", b.reasons[worst])
		} else {
			first := findings[0]
			action = fmt.Sprintf("%d de %d destinos (%s): %s",
				first.Count, len(b.verdicts), formatFindingDestinations(first), first.Action)
			if worst != VerdictActualizaApp {
				for _, f := range findings[1:] {
					if f.Verdict == VerdictActualizaApp {
						action += " Además: " + f.Action
						break
					}
				}
			}
		}

		apps = append(apps, AppSummary{
			AppName:          b.appName,
			Executable:       b.executable,
			IsSystem:         IsSystemComponent(b.appName, b.executable),
			Client:           b.client,
			DestinationCount: len(b.verdicts),
			WorstVerdict:     worst,
			VerdictCounts:    CountVerdicts(b.verdicts),
			Findings:         findings,
			Action:           action,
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

func sortedSet(m map[string]struct{}) []string {
	if len(m) == 0 {
		return []string{}
	}
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func formatFindingDestinations(f Finding) string {
	s := strings.Join(f.Destinations, ", ")
	if f.MoreDestinations > 0 {
		if s != "" {
			s += fmt.Sprintf(" y %d más", f.MoreDestinations)
		} else {
			s = fmt.Sprintf("%d más", f.MoreDestinations)
		}
	}
	return s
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
		AppsSeen:             len(apps),
		TotalConnections:     len(conns),
		IndeterminateByCause: make(map[string]int),
	}

	for _, app := range apps {
		if app.VerdictCounts[VerdictActualizaApp] > 0 || (app.VerdictCounts == nil && app.WorstVerdict == VerdictActualizaApp) {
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
			cause := c.IndeterminateCause
			if cause == "" {
				cause = IndeterminateCauseOf(c.Probe)
			}
			s.IndeterminateByCause[cause]++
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
