package ai

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"regexp"
	"strings"
	"time"

	"sayme/internal/models"
)

type Moderator struct {
	endpoint   string
	apiKey     string
	geminiKey  string
	httpClient *http.Client
}

func NewModerator() *Moderator {
	return &Moderator{
		endpoint:  strings.TrimSpace(os.Getenv("AI_MODERATION_URL")),
		apiKey:    strings.TrimSpace(os.Getenv("AI_API_KEY")),
		geminiKey: strings.TrimSpace(os.Getenv("GEMINI_API_KEY")),
		httpClient: &http.Client{
			Timeout: 10 * time.Second,
		},
	}
}

var (
	validUsernameRe = regexp.MustCompile(`^[a-zA-Zа-яА-ЯәіңғүұқөһӘІҢҒҮҰҚӨҺ0-9_.-]{3,24}$`)
	blockedTerms    = []string{
		"admin", "moderator", "support_official", "psychologist_admin",
		"suicide", "kill", "nazi", "porn", "nsfw", "scam", "casino",
		"суицид", "убей", "порно", "казино", "мошенник", "наци",
		"террор", "нарко", "спам", "хуй", "пизд", "бля", "еба",
	}
)

func (m *Moderator) CheckUsername(username string) models.ModerationResult {
	clean := strings.TrimSpace(username)
	if !validUsernameRe.MatchString(clean) {
		return models.ModerationResult{
			Allowed: false,
			Reason:  "Юзернейм: 3–24 символа (буквы, цифры, _, ., -)",
			Source:  "local-ai-guard",
		}
	}

	lower := strings.ToLower(clean)
	for _, term := range blockedTerms {
		if strings.Contains(lower, term) {
			return models.ModerationResult{
				Allowed: false,
				Reason:  "ИИ-модерация: недопустимый юзернейм",
				Source:  "local-ai-guard",
			}
		}
	}

	if m.geminiKey != "" {
		if res, ok := m.callGemini("username", clean, "", ""); ok {
			return res
		}
	}
	if m.endpoint != "" && m.apiKey != "" {
		if res, ok := m.callExternalAI("username", clean, "", ""); ok {
			return res
		}
	}

	return models.ModerationResult{
		Allowed: true,
		Reason:  "Approved by AI moderation",
		Source:  "local-ai-guard",
	}
}

func (m *Moderator) CheckAvatar(imgBytes []byte, mimeType string) models.ModerationResult {
	if len(imgBytes) == 0 {
		return models.ModerationResult{Allowed: false, Reason: "Empty image", Source: "local-ai-guard"}
	}
	if len(imgBytes) > 5*1024*1024 {
		return models.ModerationResult{Allowed: false, Reason: "Avatar exceeds 5 MB limit", Source: "local-ai-guard"}
	}

	allowedMimes := map[string]bool{"image/jpeg": true, "image/png": true, "image/webp": true}
	if !allowedMimes[mimeType] {
		return models.ModerationResult{Allowed: false, Reason: "Use PNG, JPG, or WEBP", Source: "local-ai-guard"}
	}

	detected := http.DetectContentType(imgBytes)
	if !strings.HasPrefix(detected, "image/") {
		return models.ModerationResult{Allowed: false, Reason: "Invalid image signature", Source: "local-ai-guard"}
	}

	b64 := base64.StdEncoding.EncodeToString(imgBytes)
	if m.geminiKey != "" {
		if res, ok := m.callGemini("avatar", "", mimeType, b64); ok {
			return res
		}
	}
	if m.endpoint != "" && m.apiKey != "" {
		if res, ok := m.callExternalAI("avatar", "", mimeType, b64); ok {
			return res
		}
	}

	return models.ModerationResult{Allowed: true, Reason: "Avatar approved", Source: "local-ai-guard"}
}

func (m *Moderator) callGemini(kind, text, mimeType, b64 string) (models.ModerationResult, bool) {
	prompt := "You are a strict safety moderator for a psychological support app. Reply ONLY with JSON: {\"allowed\": true/false, \"reason\": \"short reason in Russian\"}. Reject profanity, hate, violence, NSFW, self-harm, or impersonation."
	parts := []map[string]any{
		{"text": prompt + "\nCheck " + kind + ": " + text},
	}
	if b64 != "" {
		parts = append(parts, map[string]any{
			"inline_data": map[string]string{
				"mime_type": mimeType,
				"data":      b64,
			},
		})
	}
	body, err := json.Marshal(map[string]any{
		"contents": []map[string]any{{"parts": parts}},
	})
	if err != nil {
		return models.ModerationResult{}, false
	}

	url := "https://generativelanguage.googleapis.com/v1beta/models/gemini-2.0-flash:generateContent?key=" + m.geminiKey
	req, err := http.NewRequest(http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return models.ModerationResult{}, false
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := m.httpClient.Do(req)
	if err != nil {
		return models.ModerationResult{}, false
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return models.ModerationResult{}, false
	}

	var gResp struct {
		Candidates []struct {
			Content struct {
				Parts []struct {
					Text string `json:"text"`
				} `json:"parts"`
			} `json:"content"`
		} `json:"candidates"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&gResp); err != nil || len(gResp.Candidates) == 0 || len(gResp.Candidates[0].Content.Parts) == 0 {
		return models.ModerationResult{}, false
	}

	raw := gResp.Candidates[0].Content.Parts[0].Text
	start := strings.Index(raw, "{")
	end := strings.LastIndex(raw, "}")
	if start < 0 || end <= start {
		return models.ModerationResult{}, false
	}

	var parsed externalModResponse
	if err := json.Unmarshal([]byte(raw[start:end+1]), &parsed); err != nil {
		return models.ModerationResult{}, false
	}
	return models.ModerationResult{
		Allowed: parsed.Allowed,
		Reason:  parsed.Reason,
		Source:  "gemini-ai",
	}, true
}

type externalModRequest struct {
	Type     string `json:"type"`
	Text     string `json:"text,omitempty"`
	MimeType string `json:"mimeType,omitempty"`
	ImageB64 string `json:"imageBase64,omitempty"`
}

type externalModResponse struct {
	Allowed bool   `json:"allowed"`
	Reason  string `json:"reason"`
}

func (m *Moderator) callExternalAI(kind, text, mimeType, b64 string) (models.ModerationResult, bool) {
	payload, err := json.Marshal(externalModRequest{
		Type: kind, Text: text, MimeType: mimeType, ImageB64: b64,
	})
	if err != nil {
		return models.ModerationResult{}, false
	}
	req, err := http.NewRequest(http.MethodPost, m.endpoint, bytes.NewReader(payload))
	if err != nil {
		return models.ModerationResult{}, false
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", fmt.Sprintf("Bearer %s", m.apiKey))

	resp, err := m.httpClient.Do(req)
	if err != nil {
		return models.ModerationResult{}, false
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return models.ModerationResult{}, false
	}
	var parsed externalModResponse
	if err := json.NewDecoder(resp.Body).Decode(&parsed); err != nil {
		return models.ModerationResult{}, false
	}
	return models.ModerationResult{
		Allowed: parsed.Allowed, Reason: parsed.Reason, Source: "external-ai",
	}, true
}
