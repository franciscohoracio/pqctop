package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestGenerateTokenAtLeast128Bits(t *testing.T) {
	tok1, err := GenerateToken()
	if err != nil {
		t.Fatalf("GenerateToken failed: %v", err)
	}
	tok2, err := GenerateToken()
	if err != nil {
		t.Fatalf("GenerateToken failed: %v", err)
	}
	// 128 bits = 16 bytes = 32 hex chars.
	if len(tok1) < 32 {
		t.Errorf("token length = %d, want >= 32 hex chars (128 bits)", len(tok1))
	}
	if tok1 == tok2 {
		t.Errorf("expected distinct random tokens")
	}
}

func TestSecurityMiddlewareScenarios(t *testing.T) {
	const (
		port  = 43210
		token = "0123456789abcdef0123456789abcdef"
	)

	postCalled := false
	inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			postCalled = true
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	})

	h := securityMiddleware(port, token, inner)

	t.Run("DNS rebinding invalid Host -> 403", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "http://atacante.example:43210/api/snapshot", nil)
		req.Host = "atacante.example:43210"
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)

		if rec.Code != http.StatusForbidden {
			t.Fatalf("status = %d, want 403", rec.Code)
		}
		if strings.Contains(rec.Body.String(), `"ok"`) {
			t.Errorf("403 response leaked payload: %q", rec.Body.String())
		}
	})

	t.Run("API sin token ni cookie -> 401 sin datos", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:43210/api/snapshot", nil)
		req.Host = "127.0.0.1:43210"
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)

		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("status = %d, want 401", rec.Code)
		}
		if strings.Contains(rec.Body.String(), `"ok"`) {
			t.Errorf("401 response leaked payload: %q", rec.Body.String())
		}
		if rec.Header().Get("Access-Control-Allow-Origin") != "" {
			t.Errorf("must not emit CORS headers")
		}
	})

	t.Run("Bootstrap GET /?t=<token> fija cookie HttpOnly SameSite=Strict y redirige", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:43210/?t="+token, nil)
		req.Host = "127.0.0.1:43210"
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)

		if rec.Code != http.StatusFound {
			t.Fatalf("status = %d, want 302", rec.Code)
		}
		if loc := rec.Header().Get("Location"); loc != "/" {
			t.Errorf("Location = %q, want /", loc)
		}
		cookies := rec.Result().Cookies()
		if len(cookies) != 1 {
			t.Fatalf("expected 1 cookie, got %d", len(cookies))
		}
		c := cookies[0]
		if c.Name != CookieName || c.Value != token || !c.HttpOnly || c.SameSite != http.SameSiteStrictMode {
			t.Errorf("unexpected cookie attributes: %+v", c)
		}
		if csp := rec.Header().Get("Content-Security-Policy"); !strings.Contains(csp, "default-src 'self'") || !strings.Contains(csp, "frame-ancestors 'none'") || !strings.Contains(csp, "base-uri 'none'") {
			t.Errorf("CSP = %q, want hardened default-src/frame-ancestors/base-uri directives", csp)
		}
		if cc := rec.Header().Get("Cache-Control"); cc != "" {
			t.Errorf("bootstrap Cache-Control = %q, want empty", cc)
		}

		// Subsequent request with that cookie succeeds.
		req2 := httptest.NewRequest(http.MethodGet, "http://localhost:43210/api/snapshot", nil)
		req2.Host = "localhost:43210"
		req2.AddCookie(c)
		rec2 := httptest.NewRecorder()
		h.ServeHTTP(rec2, req2)
		if rec2.Code != http.StatusOK {
			t.Fatalf("authenticated request status = %d, want 200", rec2.Code)
		}
		if cc := rec2.Header().Get("Cache-Control"); cc != "no-store" {
			t.Errorf("API Cache-Control = %q, want no-store", cc)
		}
	})

	t.Run("POST de otro origen -> rechazado 403 sin ejecutar handler", func(t *testing.T) {
		postCalled = false
		req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:43210/api/probe", strings.NewReader(`{"target":"example.com"}`))
		req.Host = "127.0.0.1:43210"
		req.Header.Set("Origin", "https://evil.example")
		req.AddCookie(&http.Cookie{Name: CookieName, Value: token})
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)

		if rec.Code != http.StatusForbidden {
			t.Fatalf("cross-origin POST status = %d, want 403", rec.Code)
		}
		if postCalled {
			t.Fatalf("handler MUST NOT run for cross-origin POST")
		}
	})

	t.Run("POST del propio origen -> 200", func(t *testing.T) {
		postCalled = false
		req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:43210/api/probe", strings.NewReader(`{"target":"example.com"}`))
		req.Host = "127.0.0.1:43210"
		req.Header.Set("Origin", "http://127.0.0.1:43210")
		req.AddCookie(&http.Cookie{Name: CookieName, Value: token})
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK || !postCalled {
			t.Fatalf("same-origin POST status = %d, postCalled = %v", rec.Code, postCalled)
		}
	})
}
