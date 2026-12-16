package middleware

import (
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"
)

type rateBucket struct {
	count   int
	resetAt time.Time
}

type RateLimiter struct {
	mu      sync.Mutex
	buckets map[string]*rateBucket
}

func NewRateLimiter() *RateLimiter {
	rl := &RateLimiter{
		buckets: make(map[string]*rateBucket),
	}
	go rl.cleanupLoop()
	return rl
}

func (rl *RateLimiter) cleanupLoop() {
	ticker := time.NewTicker(5 * time.Minute)
	defer ticker.Stop()
	for range ticker.C {
		now := time.Now()
		rl.mu.Lock()
		for k, b := range rl.buckets {
			if now.After(b.resetAt) {
				delete(rl.buckets, k)
			}
		}
		rl.mu.Unlock()
	}
}

func (rl *RateLimiter) Allow(key string, limit int, window time.Duration) bool {
	now := time.Now()
	rl.mu.Lock()
	defer rl.mu.Unlock()

	b, ok := rl.buckets[key]
	if !ok || now.After(b.resetAt) {
		rl.buckets[key] = &rateBucket{
			count:   1,
			resetAt: now.Add(window),
		}
		return true
	}
	if b.count >= limit {
		return false
	}
	b.count++
	return true
}

func ClientIP(r *http.Request) string {
	if xff := strings.TrimSpace(r.Header.Get("X-Forwarded-For")); xff != "" {
		parts := strings.Split(xff, ",")
		if len(parts) > 0 {
			ip := strings.TrimSpace(parts[0])
			if ip != "" {
				return ip
			}
		}
	}
	if xrip := strings.TrimSpace(r.Header.Get("X-Real-IP")); xrip != "" {
		return xrip
	}
	host, _, err := net.SplitHostPort(strings.TrimSpace(r.RemoteAddr))
	if err == nil && host != "" {
		return host
	}
	return r.RemoteAddr
}

func isHTTPS(r *http.Request) bool {
	return r.TLS != nil || strings.EqualFold(strings.TrimSpace(r.Header.Get("X-Forwarded-Proto")), "https")
}

func allowedOrigin(origin, host string) bool {
	if origin == "" {
		return true
	}
	if extra := strings.TrimSpace(os.Getenv("ALLOWED_ORIGINS")); extra != "" {
		for _, item := range strings.Split(extra, ",") {
			if strings.EqualFold(strings.TrimSpace(item), origin) {
				return true
			}
		}
	}
	originHost := strings.TrimPrefix(origin, "https://")
	originHost = strings.TrimPrefix(originHost, "http://")
	return strings.EqualFold(originHost, host)
}

// Security wraps the HTTP handler with security headers, CORS/CSRF origin checks, and per-IP rate limiting.
func Security(rl *RateLimiter, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "strict-origin-when-cross-origin")
		h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
		h.Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'")
		if isHTTPS(r) {
			h.Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
		}

		origin := strings.TrimSpace(r.Header.Get("Origin"))
		if origin != "" {
			if !allowedOrigin(origin, r.Host) {
				http.Error(w, `{"error":"forbidden origin"}`, http.StatusForbidden)
				return
			}
			h.Set("Access-Control-Allow-Origin", origin)
			h.Set("Vary", "Origin")
			h.Set("Access-Control-Allow-Credentials", "true")
			h.Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
			h.Set("Access-Control-Allow-Headers", "Content-Type, X-Requested-With, X-Admin-Key")
		}

		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}

		// CSRF protection for state-changing API requests
		if strings.HasPrefix(r.URL.Path, "/api/") && r.Method != http.MethodGet && r.Method != http.MethodHead {
			if origin != "" && !allowedOrigin(origin, r.Host) {
				http.Error(w, `{"error":"csrf origin mismatch"}`, http.StatusForbidden)
				return
			}
			if ref := strings.TrimSpace(r.Header.Get("Referer")); origin == "" && ref != "" {
				// Basic referer host match when Origin is omitted
				refNoProto := strings.TrimPrefix(strings.TrimPrefix(ref, "https://"), "http://")
				refHost := strings.SplitN(refNoProto, "/", 2)[0]
				if !strings.EqualFold(refHost, r.Host) && !allowedOrigin("https://"+refHost, r.Host) {
					http.Error(w, `{"error":"csrf referer mismatch"}`, http.StatusForbidden)
					return
				}
			}
		}

		if strings.HasPrefix(r.URL.Path, "/api/") {
			h.Set("Cache-Control", "no-store")

			ip := ClientIP(r)
			switch {
			case r.URL.Path == "/api/auth/send-code" || r.URL.Path == "/api/auth/login" || r.URL.Path == "/api/auth/register":
				if !rl.Allow("auth:"+ip, 12, time.Minute) {
					http.Error(w, `{"error":"Слишком много попыток, подождите минуту / Тым көп әрекет, 1 минут күтіңіз"}`, http.StatusTooManyRequests)
					return
				}
			case r.Method != http.MethodGet:
				if !rl.Allow("write:"+ip, 45, time.Minute) {
					http.Error(w, `{"error":"Слишком много запросов / Тым көп сұраныс"}`, http.StatusTooManyRequests)
					return
				}
			default:
				if !rl.Allow("read:"+ip, 180, time.Minute) {
					http.Error(w, `{"error":"rate limit exceeded"}`, http.StatusTooManyRequests)
					return
				}
			}
		}

		next.ServeHTTP(w, r)
	})
}
