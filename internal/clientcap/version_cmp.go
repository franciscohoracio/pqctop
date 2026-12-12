package clientcap

import (
	"fmt"
	"strconv"
	"strings"
)

// ParseVersionSegments extracts numeric dot-separated segments from a version string,
// ignoring trailing non-numeric suffixes in each segment (e.g. "10.0p2" -> [10, 0],
// "131.0.6778.85-beta" -> [131, 0, 6778, 85]).
func ParseVersionSegments(raw string) ([]int, error) {
	s := strings.TrimSpace(raw)
	s = strings.TrimPrefix(s, "v")
	s = strings.TrimPrefix(s, "V")
	if s == "" {
		return nil, fmt.Errorf("versión vacía")
	}

	parts := strings.Split(s, ".")
	segs := make([]int, 0, len(parts))
	for _, p := range parts {
		digits := leadingDigits(p)
		if digits == "" {
			if len(segs) == 0 {
				return nil, fmt.Errorf("versión inválida %q", raw)
			}
			break
		}
		n, err := strconv.Atoi(digits)
		if err != nil {
			return nil, fmt.Errorf("segmento inválido en versión %q: %w", raw, err)
		}
		segs = append(segs, n)
	}
	if len(segs) == 0 {
		return nil, fmt.Errorf("versión inválida %q", raw)
	}
	return segs, nil
}

// CompareVersions compares two version strings by numeric segments.
// Returns -1 if a < b, 0 if a == b, and +1 if a > b.
func CompareVersions(a, b string) (int, error) {
	sa, err := ParseVersionSegments(a)
	if err != nil {
		return 0, err
	}
	sb, err := ParseVersionSegments(b)
	if err != nil {
		return 0, err
	}

	maxLen := len(sa)
	if len(sb) > maxLen {
		maxLen = len(sb)
	}
	for i := 0; i < maxLen; i++ {
		va, vb := 0, 0
		if i < len(sa) {
			va = sa[i]
		}
		if i < len(sb) {
			vb = sb[i]
		}
		if va < vb {
			return -1, nil
		}
		if va > vb {
			return 1, nil
		}
	}
	return 0, nil
}

func leadingDigits(s string) string {
	i := 0
	for i < len(s) && s[i] >= '0' && s[i] <= '9' {
		i++
	}
	return s[:i]
}
