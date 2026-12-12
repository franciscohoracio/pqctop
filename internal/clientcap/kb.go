package clientcap

import (
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"pqc-monitor/data"
)

// AppEntry describes a known application's minimum PQC-capable version.
type AppEntry struct {
	ID          string              `json:"id"`
	Name        string              `json:"name"`
	Protocol    string              `json:"protocol"`
	Executables map[string][]string `json:"executables"`
	MinVersion  string              `json:"min_version"`
	Algorithm   string              `json:"algorithm"`
	Source      string              `json:"source"`
	Verified    string              `json:"verified"`
	Notes       string              `json:"notes,omitempty"`
}

// KnowledgeBase is the parsed structure of apps.json.
type KnowledgeBase struct {
	Apps []AppEntry `json:"apps"`
}

// ParseKB parses and validates a JSON knowledge base buffer.
func ParseKB(raw []byte) (*KnowledgeBase, error) {
	var kb KnowledgeBase
	if err := json.Unmarshal(raw, &kb); err != nil {
		return nil, fmt.Errorf("JSON inválido: %w", err)
	}
	if err := ValidateKB(&kb); err != nil {
		return nil, err
	}
	return &kb, nil
}

// ValidateKB enforces the apps.json schema, including mandatory source URL and verified date.
func ValidateKB(kb *KnowledgeBase) error {
	if kb == nil || len(kb.Apps) == 0 {
		return fmt.Errorf("la base de conocimiento debe contener al menos una entrada en 'apps'")
	}
	seenIDs := make(map[string]struct{}, len(kb.Apps))
	for i, e := range kb.Apps {
		if strings.TrimSpace(e.ID) == "" {
			return fmt.Errorf("entrada #%d: falta 'id'", i)
		}
		if _, dup := seenIDs[e.ID]; dup {
			return fmt.Errorf("entrada %q: 'id' duplicado", e.ID)
		}
		seenIDs[e.ID] = struct{}{}

		if strings.TrimSpace(e.Name) == "" {
			return fmt.Errorf("entrada %q: falta 'name'", e.ID)
		}
		proto := strings.ToLower(strings.TrimSpace(e.Protocol))
		if proto != "tls" && proto != "ssh" {
			return fmt.Errorf("entrada %q: 'protocol' inválido %q (debe ser 'tls' o 'ssh')", e.ID, e.Protocol)
		}
		totalExes := 0
		for osName, list := range e.Executables {
			switch osName {
			case "windows", "darwin", "linux":
			default:
				return fmt.Errorf("entrada %q: sistema operativo desconocido %q", e.ID, osName)
			}
			for _, exe := range list {
				if strings.TrimSpace(exe) != "" {
					totalExes++
				}
			}
		}
		if totalExes == 0 {
			return fmt.Errorf("entrada %q: debe incluir al menos un ejecutable en 'executables'", e.ID)
		}
		if _, err := ParseVersionSegments(e.MinVersion); err != nil {
			return fmt.Errorf("entrada %q: 'min_version' inválida (%w)", e.ID, err)
		}
		if strings.TrimSpace(e.Algorithm) == "" {
			return fmt.Errorf("entrada %q: falta 'algorithm'", e.ID)
		}
		if err := validateSourceURL(e.Source); err != nil {
			return fmt.Errorf("entrada %q: 'source' inválido (%w)", e.ID, err)
		}
		if _, err := time.Parse("2006-01-02", strings.TrimSpace(e.Verified)); err != nil {
			return fmt.Errorf("entrada %q: 'verified' debe tener formato YYYY-MM-DD (recibido %q)", e.ID, e.Verified)
		}
	}
	return nil
}

func validateSourceURL(raw string) error {
	s := strings.TrimSpace(raw)
	if s == "" {
		return fmt.Errorf("URL de fuente obligatoria")
	}
	u, err := url.ParseRequestURI(s)
	if err != nil {
		return err
	}
	if (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return fmt.Errorf("debe ser una URL http(s) con host válido: %q", raw)
	}
	return nil
}

// LoadEmbeddedKB loads and validates the built-in data/apps.json.
func LoadEmbeddedKB() (*KnowledgeBase, error) {
	return ParseKB(data.AppsJSON)
}

// LoadKB loads the embedded knowledge base and optionally merges a user --apps-db file
// whose entries take priority over the embedded ones.
func LoadKB(userPath string) (*KnowledgeBase, error) {
	base, err := LoadEmbeddedKB()
	if err != nil {
		return nil, fmt.Errorf("error cargando apps.json embebido: %w", err)
	}
	if strings.TrimSpace(userPath) == "" {
		return base, nil
	}
	raw, err := os.ReadFile(userPath)
	if err != nil {
		return nil, fmt.Errorf("leyendo %s: %w", userPath, err)
	}
	override, err := ParseKB(raw)
	if err != nil {
		return nil, fmt.Errorf("archivo %s inválido: %w", userPath, err)
	}
	return MergeKB(base, override), nil
}

// MergeKB merges override onto base so that override entries replace matching IDs
// and take priority during lookup.
func MergeKB(base, override *KnowledgeBase) *KnowledgeBase {
	if override == nil {
		return base
	}
	if base == nil {
		return override
	}

	overrideIDs := make(map[string]struct{}, len(override.Apps))
	merged := make([]AppEntry, 0, len(override.Apps)+len(base.Apps))

	// Put override entries first so executable lookups always prefer user definitions.
	for _, e := range override.Apps {
		overrideIDs[e.ID] = struct{}{}
		merged = append(merged, e)
	}
	for _, e := range base.Apps {
		if _, replaced := overrideIDs[e.ID]; replaced {
			continue
		}
		merged = append(merged, e)
	}

	return &KnowledgeBase{Apps: merged}
}

// Match finds the first entry matching protocol and any of the candidate executable/bundle names
// for the given OS (defaults to runtime.GOOS when goos == "").
func (kb *KnowledgeBase) Match(goos, protocol string, candidateNames ...string) (AppEntry, bool) {
	if kb == nil {
		return AppEntry{}, false
	}
	if goos == "" {
		goos = runtime.GOOS
	}
	proto := strings.ToLower(strings.TrimSpace(protocol))

	var normCandidates []string
	for _, c := range candidateNames {
		c = strings.TrimSpace(c)
		if c == "" {
			continue
		}
		normCandidates = append(normCandidates, c)
		base := filepath.Base(c)
		if base != c {
			normCandidates = append(normCandidates, base)
		}
	}
	if len(normCandidates) == 0 {
		return AppEntry{}, false
	}

	caseInsensitive := goos == "windows" || goos == "darwin"

	for _, entry := range kb.Apps {
		if strings.ToLower(entry.Protocol) != proto {
			continue
		}
		exes := entry.Executables[goos]
		for _, rule := range exes {
			for _, cand := range normCandidates {
				if matchName(cand, rule, caseInsensitive) {
					return entry, true
				}
			}
		}
	}
	return AppEntry{}, false
}

func matchName(candidate, rule string, caseInsensitive bool) bool {
	if caseInsensitive {
		return strings.EqualFold(candidate, rule)
	}
	return candidate == rule
}
