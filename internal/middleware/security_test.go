package middleware

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestRateLimiterBlocksAfterLimit(t *testing.T) {
	rl := NewRateLimiter()
	for i := 0; i < 3; i++ {
		if !rl.Allow("k1", 3, time.Minute) {
			t.Fatalf("expected request %d to be allowed", i+1)
		}
	}
	if rl.Allow("k1", 3, time.Minute) {
		t.Fatal("expected 4th request to be rate-limited")
	}
}

func TestSecurityHeadersAndCSRF(t *testing.T) {
	rl := NewRateLimiter()
	handler := Security(rl, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	// Valid same-origin request
	req := httptest.NewRequest(http.MethodPost, "https://sayme-app.onrender.com/api/posts", nil)
	req.Host = "sayme-app.onrender.com"
	req.Header.Set("Origin", "https://sayme-app.onrender.com")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}
	if rec.Header().Get("X-Frame-Options") != "DENY" {
		t.Fatal("missing X-Frame-Options header")
	}
	if rec.Header().Get("Content-Security-Policy") == "" {
		t.Fatal("missing CSP header")
	}

	// Cross-origin CSRF attempt
	evil := httptest.NewRequest(http.MethodPost, "https://sayme-app.onrender.com/api/posts", nil)
	evil.Host = "sayme-app.onrender.com"
	evil.Header.Set("Origin", "https://evil-site.example")
	evilRec := httptest.NewRecorder()
	handler.ServeHTTP(evilRec, evil)

	if evilRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for cross-origin POST, got %d", evilRec.Code)
	}
}
