package auth

import (
	"testing"
	"time"
)

func TestHashAndVerifyPassword(t *testing.T) {
	hash, err := HashPassword("strong-pass-123")
	if err != nil {
		t.Fatalf("HashPassword failed: %v", err)
	}
	if !VerifyPassword("strong-pass-123", hash) {
		t.Fatal("VerifyPassword returned false for valid password")
	}
	if VerifyPassword("wrong-pass", hash) {
		t.Fatal("VerifyPassword returned true for wrong password")
	}
}

func TestSignAndVerifyToken(t *testing.T) {
	svc := NewService()
	token := svc.SignToken("usr_12345", time.Hour)

	uid, err := svc.VerifyToken(token)
	if err != nil {
		t.Fatalf("VerifyToken failed: %v", err)
	}
	if uid != "usr_12345" {
		t.Fatalf("expected usr_12345, got %s", uid)
	}

	if _, err := svc.VerifyToken(token + "tamper"); err == nil {
		t.Fatal("expected error for tampered token")
	}

	expired := svc.SignToken("usr_12345", -time.Minute)
	if _, err := svc.VerifyToken(expired); err == nil {
		t.Fatal("expected error for expired token")
	}
}

func TestGenerateEmailCodeFormat(t *testing.T) {
	code := GenerateEmailCode()
	if len(code) != 6 {
		t.Fatalf("expected 6-digit code, got %q", code)
	}
}
