package server

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"fmt"
	"net/http"
	"strings"
)

// CookieName is the session cookie carrying the 128-bit local access token.
const CookieName = "pqc_monitor_token"

// GenerateToken generates a cryptographically random 128-bit (16-byte) hex token.
func GenerateToken() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("generando token de sesión: %w", err)
	}
	return hex.EncodeToString(b[:]), nil
}

// securityMiddleware enforces D10 local-access security in strict order:
// 1) Host header must be 127.0.0.1:<port> or localhost:<port> (403 otherwise)
// 2) Security headers (CSP default-src 'self', no CORS)
// 3) Constant-time 128-bit session token check (cookie, or GET /?t= sets cookie & redirects; 401 otherwise)
// 4) Origin header validation on POST requests (403 if not GUI origin)
func securityMiddleware(port int, token string, next http.Handler) http.Handler {
	allowedHostIP := fmt.Sprintf("127.0.0.1:%d", port)
	allowedHostLocal := fmt.Sprintf("localhost:%d", port)
	allowedOriginIP := "http://" + allowedHostIP
	allowedOriginLocal := "http://" + allowedHostLocal

	isAllowedHost := func(h string) bool {
		return strings.EqualFold(h, allowedHostIP) || strings.EqualFold(h, allowedHostLocal)
	}
	isAllowedOrigin := func(o string) bool {
		return strings.EqualFold(o, allowedOriginIP) || strings.EqualFold(o, allowedOriginLocal)
	}
	tokenMatches := func(candidate string) bool {
		if token == "" || len(candidate) != len(token) {
			return false
		}
		return subtle.ConstantTimeCompare([]byte(candidate), []byte(token)) == 1
	}

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// 1. Validate Host header against DNS rebinding.
		if !isAllowedHost(r.Host) {
			http.Error(w, "Forbidden: invalid Host header", http.StatusForbidden)
			return
		}

		// 2. Apply security headers; never emit CORS headers.
		w.Header().Set("Content-Security-Policy", "default-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'; object-src 'none'")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("X-Frame-Options", "DENY")
		if strings.HasPrefix(r.URL.Path, "/api/") {
			w.Header().Set("Cache-Control", "no-store")
		}

		// 3. Validate session token (cookie first, then bootstrap GET /?t=<token>, then API token).
		authenticated := false
		if c, err := r.Cookie(CookieName); err == nil && tokenMatches(c.Value) {
			authenticated = true
		}

		if !authenticated {
			queryToken := r.URL.Query().Get("t")
			if r.Method == http.MethodGet && r.URL.Path == "/" && tokenMatches(queryToken) {
				http.SetCookie(w, &http.Cookie{
					Name:     CookieName,
					Value:    token,
					Path:     "/",
					HttpOnly: true,
					SameSite: http.SameSiteStrictMode,
				})
				http.Redirect(w, r, "/", http.StatusFound)
				return
			}
			headerToken := r.Header.Get("X-PQC-Token")
			if tokenMatches(queryToken) || tokenMatches(headerToken) {
				authenticated = true
			}
		}

		if !authenticated {
			http.Error(w, "Unauthorized", http.StatusUnauthorized)
			return
		}

		// 4. Reject POST requests whose Origin does not match the local GUI origin.
		if r.Method == http.MethodPost {
			origin := strings.TrimSpace(r.Header.Get("Origin"))
			if !isAllowedOrigin(origin) {
				http.Error(w, "Forbidden: invalid Origin", http.StatusForbidden)
				return
			}
		}

		next.ServeHTTP(w, r)
	})
}
