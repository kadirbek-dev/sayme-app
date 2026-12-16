package main

import (
	"bufio"
	"context"
	"embed"
	"io/fs"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"sayme/internal/ai"
	"sayme/internal/auth"
	"sayme/internal/handlers"
	"sayme/internal/middleware"
	"sayme/internal/store"
)

//go:embed static/*
var staticFiles embed.FS

func loadDotEnv(path string) {
	f, err := os.Open(path)
	if err != nil {
		return
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		idx := strings.Index(line, "=")
		if idx <= 0 {
			continue
		}
		key := strings.TrimSpace(line[:idx])
		val := strings.TrimSpace(line[idx+1:])
		val = strings.Trim(val, `"'`)
		if os.Getenv(key) == "" && val != "" {
			_ = os.Setenv(key, val)
		}
	}
}

type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (sr *statusRecorder) WriteHeader(code int) {
	sr.status = code
	sr.ResponseWriter.WriteHeader(code)
}

func withRecoveryAndLogging(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		defer func() {
			if err := recover(); err != nil {
				log.Printf("[PANIC] %s %s: %v", r.Method, r.URL.Path, err)
				http.Error(w, "internal server error", http.StatusInternalServerError)
			}
		}()
		next.ServeHTTP(rec, r)
		if strings.HasPrefix(r.URL.Path, "/api/") {
			log.Printf("%s %s -> %d (%s)", r.Method, r.URL.Path, rec.status, time.Since(start).Round(time.Millisecond))
		}
	})
}

func main() {
	loadDotEnv(".env")

	port := os.Getenv("PORT")
	if port == "" {
		port = "8080"
	}
	dataDir := os.Getenv("DATA_DIR")
	if dataDir == "" {
		dataDir = "./data"
	}
	uploadDir := os.Getenv("UPLOAD_DIR")
	if uploadDir == "" {
		uploadDir = "./uploads"
	}
	devMode := os.Getenv("DEV_MODE") != "false"
	adminKey := os.Getenv("ADMIN_KEY")
	adminEmail := os.Getenv("ADMIN_EMAIL")

	if err := os.MkdirAll(uploadDir, 0o755); err != nil {
		log.Fatalf("failed to create upload dir: %v", err)
	}

	st, err := store.New(filepath.Join(dataDir, "db.json"))
	if err != nil {
		log.Fatalf("failed to initialize store: %v", err)
	}

	authSvc := auth.NewService()
	mod := ai.NewModerator()
	api := handlers.NewAPI(st, authSvc, mod, uploadDir, devMode, adminKey, adminEmail)

	mux := http.NewServeMux()
	mux.HandleFunc("/api/health", api.Health)

	mux.HandleFunc("/api/auth/send-code", api.SendEmailCode)
	mux.HandleFunc("/api/auth/register", api.Register)
	mux.HandleFunc("/api/auth/login", api.Login)
	mux.HandleFunc("/api/auth/logout", api.Logout)
	mux.HandleFunc("/api/me", api.Me)

	mux.HandleFunc("/api/settings", api.UpdateSettings)
	mux.HandleFunc("/api/profile", api.UpdateProfile)
	mux.HandleFunc("/api/users", api.ListUsers)
	mux.HandleFunc("/api/users/block", api.BlockUser)
	mux.HandleFunc("/api/users/blocked", api.BlockedUsers)
	mux.HandleFunc("/api/account/delete", api.DeleteAccount)
	mux.HandleFunc("/api/posts", api.Posts)
	mux.HandleFunc("/api/posts/like", api.ToggleLike)
	mux.HandleFunc("/api/posts/reply", api.AddReply)
	mux.HandleFunc("/api/chats", api.Chats)
	mux.HandleFunc("/api/reports", api.Reports)

	mux.HandleFunc("/api/admin/action", api.AdminAction)
	mux.HandleFunc("/api/admin/ai-test", api.AdminAITest)

	mux.Handle("/uploads/", http.StripPrefix("/uploads/", http.FileServer(http.Dir(uploadDir))))

	subFS, err := fs.Sub(staticFiles, "static")
	if err != nil {
		log.Fatalf("failed to load embedded static fs: %v", err)
	}
	serveStaticFile := func(name, contentType string) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			data, readErr := fs.ReadFile(subFS, name)
			if readErr != nil {
				http.NotFound(w, r)
				return
			}
			w.Header().Set("Content-Type", contentType)
			_, _ = w.Write(data)
		}
	}
	mux.HandleFunc("/privacy", serveStaticFile("privacy.html", "text/html; charset=utf-8"))
	mux.HandleFunc("/terms", serveStaticFile("terms.html", "text/html; charset=utf-8"))
	mux.Handle("/", http.FileServer(http.FS(subFS)))

	srv := &http.Server{
		Addr:              ":" + port,
		Handler:           withRecoveryAndLogging(middleware.Security(middleware.NewRateLimiter(), mux)),
		ReadHeaderTimeout: 10 * time.Second,
	}

	log.Printf("SayMe server running on http://0.0.0.0:%s (data: %s, devMode: %v)", port, dataDir, devMode)
	if adminEmail != "" {
		log.Printf("Admin email configured: %s", adminEmail)
	}
	if os.Getenv("RESEND_API_KEY") != "" {
		log.Printf("Resend HTTPS email enabled")
	} else if os.Getenv("SMTP_HOST") != "" {
		log.Printf("SMTP email enabled via %s", os.Getenv("SMTP_HOST"))
	} else {
		log.Printf("Email not configured -> devCode mode active")
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	go func() {
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("server error: %v", err)
		}
	}()

	<-ctx.Done()
	log.Println("Shutting down SayMe server gracefully...")
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := srv.Shutdown(shutdownCtx); err != nil {
		log.Printf("graceful shutdown error: %v", err)
	}
}
