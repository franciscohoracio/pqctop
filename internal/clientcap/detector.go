package clientcap

import (
	"context"
	"os"
	"runtime"
	"strings"
	"sync"
	"time"

	"pqc-monitor/internal/model"
)

type cacheKey struct {
	protocol string
	exePath  string
	mtime    int64
}

// Detector estimates local application PQC capability using the knowledge base,
// OS-native version resources, Go debug/buildinfo, and OpenSSH -V, cached by (exePath, mtime).
type Detector struct {
	kb         *KnowledgeBase
	goos       string
	detectGo   func(exePath string) (model.ClientCapability, bool)
	detectOS   func(exePath string) (string, string, bool)
	detectSSH  func(ctx context.Context, exePath string) (string, bool)
	statMtime  func(exePath string) int64

	mu    sync.RWMutex
	cache map[cacheKey]model.ClientCapability
}

// DetectorOption customizes a Detector.
type DetectorOption func(*Detector)

// WithKB sets the knowledge base used by Detector.
func WithKB(kb *KnowledgeBase) DetectorOption {
	return func(d *Detector) {
		if kb != nil {
			d.kb = kb
		}
	}
}

// WithGOOS overrides runtime.GOOS for KB matching (primarily for tests).
func WithGOOS(goos string) DetectorOption {
	return func(d *Detector) {
		if goos != "" {
			d.goos = goos
		}
	}
}

// WithGoDetector overrides DetectGoBinary (for tests).
func WithGoDetector(fn func(string) (model.ClientCapability, bool)) DetectorOption {
	return func(d *Detector) {
		if fn != nil {
			d.detectGo = fn
		}
	}
}

// WithOSVersionDetector overrides OS-specific app version detection (for tests).
func WithOSVersionDetector(fn func(string) (string, string, bool)) DetectorOption {
	return func(d *Detector) {
		if fn != nil {
			d.detectOS = fn
		}
	}
}

// WithOpenSSHDetector overrides OpenSSH `-V` version detection (for tests).
func WithOpenSSHDetector(fn func(context.Context, string) (string, bool)) DetectorOption {
	return func(d *Detector) {
		if fn != nil {
			d.detectSSH = fn
		}
	}
}

// NewDetector creates a Detector initialized with the embedded knowledge base (unless overridden).
func NewDetector(opts ...DetectorOption) *Detector {
	kb, _ := LoadEmbeddedKB()
	d := &Detector{
		kb:        kb,
		goos:      runtime.GOOS,
		detectGo:  DetectGoBinary,
		detectOS:  detectAppVersion,
		detectSSH: detectOpenSSHVersion,
		statMtime: fileMtimeUnixNano,
		cache:     make(map[cacheKey]model.ClientCapability),
	}
	for _, opt := range opts {
		opt(d)
	}
	return d
}

// Detect returns the estimated PQC ClientCapability for an application and protocol ("tls" or "ssh").
func (d *Detector) Detect(ctx context.Context, protocol, appName, exePath string) model.ClientCapability {
	proto := strings.ToLower(strings.TrimSpace(protocol))
	if proto == "" || proto == "quic" {
		proto = "tls"
	}

	var key cacheKey
	canCache := strings.TrimSpace(exePath) != ""
	if canCache {
		key = cacheKey{
			protocol: proto,
			exePath:  exePath,
			mtime:    d.statMtime(exePath),
		}
		d.mu.RLock()
		if cached, ok := d.cache[key]; ok {
			d.mu.RUnlock()
			return cached
		}
		d.mu.RUnlock()
	}

	result := d.detectUncached(ctx, proto, appName, exePath)

	if canCache {
		d.mu.Lock()
		d.cache[key] = result
		d.mu.Unlock()
	}
	return result
}

func (d *Detector) detectUncached(ctx context.Context, proto, appName, exePath string) model.ClientCapability {
	// 1. OpenSSH client (protocol == "ssh" and executable strictly named ssh / ssh.exe).
	if proto == "ssh" && isOpenSSHBinary(exePath) {
		if ver, ok := d.detectSSH(ctx, exePath); ok {
			minVer := "9.9"
			sourceURL := ""
			alg := "mlkem768x25519-sha256"
			displayName := "OpenSSH"
			if entry, matched := d.kb.Match(d.goos, "ssh", exePath, appName); matched {
				minVer = entry.MinVersion
				sourceURL = entry.Source
				alg = entry.Algorithm
				displayName = entry.Name
			}
			cmp, err := CompareVersions(ver, minVer)
			if err == nil {
				cap := model.ClientCapability{
					Protocol:   "ssh",
					Confidence: model.ClientConfidenceAlta,
					Source:     "OpenSSH " + ver,
					SourceURL:  sourceURL,
					AppName:    displayName,
					Version:    ver,
					MinVersion: minVer,
					Algorithm:  alg,
				}
				if cmp >= 0 {
					cap.Support = model.ClientSoporta
				} else {
					cap.Support = model.ClientNoSoporta
				}
				return cap
			}
		}
	}

	// 2. Knowledge base match + OS-native version (Windows PE resource / macOS outer .app Info.plist).
	osVer, bundleName, hasOSVer := "", "", false
	if strings.TrimSpace(exePath) != "" {
		osVer, bundleName, hasOSVer = d.detectOS(exePath)
	}

	if entry, matched := d.kb.Match(d.goos, proto, exePath, appName, bundleName); matched {
		if hasOSVer {
			if cmp, err := CompareVersions(osVer, entry.MinVersion); err == nil {
				cap := model.ClientCapability{
					Protocol:   proto,
					Confidence: model.ClientConfidenceAlta,
					Source:     entry.Source,
					SourceURL:  entry.Source,
					AppName:    entry.Name,
					Version:    osVer,
					MinVersion: entry.MinVersion,
					Algorithm:  entry.Algorithm,
				}
				if cmp >= 0 {
					cap.Support = model.ClientSoporta
				} else {
					cap.Support = model.ClientNoSoporta
				}
				return cap
			}
		}
	}

	// 3. Go binary detection via debug/buildinfo (TLS only, confidence media).
	if proto == "tls" && strings.TrimSpace(exePath) != "" {
		if goCap, ok := d.detectGo(exePath); ok {
			return goCap
		}
	}

	// 4. Fallback: unknown.
	return model.ClientCapability{
		Protocol: proto,
		Support:  model.ClientDesconocido,
		Source:   "sin datos",
	}
}

func fileMtimeUnixNano(exePath string) int64 {
	st, err := os.Stat(exePath)
	if err != nil {
		return time.Time{}.UnixNano()
	}
	return st.ModTime().UnixNano()
}
