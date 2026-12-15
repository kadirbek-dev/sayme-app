package auth

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/smtp"
	"os"
	"strings"
	"time"
)

// ErrResendSandbox indicates Resend rejected a recipient because no custom domain is verified yet.
var ErrResendSandbox = errors.New("resend sandbox restriction (status 403)")

type Service struct {
	secret []byte
}

func NewService() *Service {
	secret := os.Getenv("AUTH_SECRET")
	if secret == "" {
		buf := make([]byte, 32)
		_, _ = rand.Read(buf)
		secret = hex.EncodeToString(buf)
	}
	return &Service{secret: []byte(secret)}
}

func RandomID(prefix string) string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return prefix + "_" + hex.EncodeToString(b)
}

func GenerateEmailCode() string {
	b := make([]byte, 4)
	_, _ = rand.Read(b)
	n := (int(b[0])<<24 | int(b[1])<<16 | int(b[2])<<8 | int(b[3])) & 0x7fffffff
	return fmt.Sprintf("%06d", n%1000000)
}

func HashPassword(password string) (string, error) {
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	sum := stretchHash(password, salt)
	return hex.EncodeToString(salt) + ":" + hex.EncodeToString(sum), nil
}

func VerifyPassword(password, stored string) bool {
	parts := strings.Split(stored, ":")
	if len(parts) != 2 {
		return false
	}
	salt, err := hex.DecodeString(parts[0])
	if err != nil {
		return false
	}
	expected, err := hex.DecodeString(parts[1])
	if err != nil {
		return false
	}
	actual := stretchHash(password, salt)
	return subtle.ConstantTimeCompare(actual, expected) == 1
}

func stretchHash(password string, salt []byte) []byte {
	h := sha256.New()
	h.Write(salt)
	h.Write([]byte(password))
	digest := h.Sum(nil)
	for i := 0; i < 10000; i++ {
		h.Reset()
		h.Write(digest)
		h.Write(salt)
		digest = h.Sum(nil)
	}
	return digest
}

func (s *Service) SignToken(userID string, ttl time.Duration) string {
	exp := time.Now().Add(ttl).Unix()
	payload := fmt.Sprintf("%s|%d", userID, exp)
	mac := hmac.New(sha256.New, s.secret)
	mac.Write([]byte(payload))
	sig := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	encodedPayload := base64.RawURLEncoding.EncodeToString([]byte(payload))
	return encodedPayload + "." + sig
}

func (s *Service) VerifyToken(token string) (string, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 2 {
		return "", errors.New("invalid token format")
	}
	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return "", errors.New("invalid payload")
	}
	mac := hmac.New(sha256.New, s.secret)
	mac.Write(payloadBytes)
	expectedSig := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	if subtle.ConstantTimeCompare([]byte(parts[1]), []byte(expectedSig)) != 1 {
		return "", errors.New("invalid signature")
	}

	var userID string
	var exp int64
	if _, err := fmt.Sscanf(strings.ReplaceAll(string(payloadBytes), "|", " "), "%s %d", &userID, &exp); err != nil {
		return "", errors.New("malformed claims")
	}
	if time.Now().Unix() > exp {
		return "", errors.New("token expired")
	}
	return userID, nil
}

func sendViaResend(apiKey, from, toEmail, code string) error {
	if from == "" {
		from = "SayMe <onboarding@resend.dev>"
	}
	payload := map[string]any{
		"from":    from,
		"to":      []string{toEmail},
		"subject": "SayMe — Код подтверждения / Растау коды",
		"text":    fmt.Sprintf("Ваш код подтверждения SayMe: %s\nСіздің SayMe растау кодыңыз: %s\n\nКод действителен 15 минут.", code, code),
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	req, err := http.NewRequest(http.MethodPost, "https://api.resend.com/emails", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+apiKey)

	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusForbidden {
		return ErrResendSandbox
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("resend API error: status %d", resp.StatusCode)
	}
	return nil
}

func SendVerificationEmail(toEmail, code string) error {
	resendKey := strings.TrimSpace(os.Getenv("RESEND_API_KEY"))
	if resendKey != "" {
		resendFrom := strings.TrimSpace(os.Getenv("RESEND_FROM"))
		return sendViaResend(resendKey, resendFrom, toEmail, code)
	}

	host := strings.TrimSpace(os.Getenv("SMTP_HOST"))
	port := strings.TrimSpace(os.Getenv("SMTP_PORT"))
	user := strings.TrimSpace(os.Getenv("SMTP_USER"))
	pass := strings.TrimSpace(os.Getenv("SMTP_PASS"))
	from := strings.TrimSpace(os.Getenv("SMTP_FROM"))
	if from == "" {
		from = user
	}

	if host == "" || port == "" || user == "" || pass == "" {
		log.Printf("[DEV EMAIL] Verification code for %s: %s", toEmail, code)
		return nil
	}

	subject := "SayMe — Код подтверждения / Растау коды"
	msg := fmt.Sprintf(
		"From: %s\r\nTo: %s\r\nSubject: %s\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=UTF-8\r\n\r\nВаш код подтверждения SayMe: %s\nСіздің SayMe растау кодыңыз: %s\n\nКод действителен 15 минут.",
		from, toEmail, subject, code, code,
	)

	smtpAuth := smtp.PlainAuth("", user, pass, host)
	addr := host + ":" + port

	if port == "465" {
		conn, err := tls.Dial("tcp", addr, &tls.Config{ServerName: host})
		if err != nil {
			return err
		}
		client, err := smtp.NewClient(conn, host)
		if err != nil {
			return err
		}
		defer client.Close()
		if err := client.Auth(smtpAuth); err != nil {
			return err
		}
		if err := client.Mail(from); err != nil {
			return err
		}
		if err := client.Rcpt(toEmail); err != nil {
			return err
		}
		w, err := client.Data()
		if err != nil {
			return err
		}
		if _, err := w.Write([]byte(msg)); err != nil {
			return err
		}
		if err := w.Close(); err != nil {
			return err
		}
		return client.Quit()
	}

	return smtp.SendMail(addr, smtpAuth, from, []string{toEmail}, []byte(msg))
}
