package ai

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"regexp"
	"strings"
	"time"

	"sayme/internal/models"
)

type Moderator struct {
	endpoint      string
	apiKey        string
	geminiKey     string
	groqKey       string
	openrouterKey string
	deepseekKey   string
	httpClient    *http.Client
}

func NewModerator() *Moderator {
	return &Moderator{
		endpoint:      strings.TrimSpace(os.Getenv("AI_MODERATION_URL")),
		apiKey:        strings.TrimSpace(os.Getenv("AI_API_KEY")),
		geminiKey:     strings.TrimSpace(os.Getenv("GEMINI_API_KEY")),
		groqKey:       strings.TrimSpace(os.Getenv("GROQ_API_KEY")),
		openrouterKey: strings.TrimSpace(os.Getenv("OPENROUTER_API_KEY")),
		deepseekKey:   strings.TrimSpace(os.Getenv("DEEPSEEK_API_KEY")),
		httpClient: &http.Client{
			Timeout: 12 * time.Second,
		},
	}
}

var (
	validUsernameRe = regexp.MustCompile(`^[a-zA-Zа-яА-ЯәіңғүұқөһӘІҢҒҮҰҚӨҺ0-9_.-]{3,24}$`)
	blockedTerms    = []string{
		"admin", "moderator", "support_official", "psychologist_admin",
		"suicide", "kill", "nazi", "porn", "nsfw", "scam", "casino",
		"pidor", "pidar", "faggot", "bitch", "whore", "slut",
		"суицид", "убей", "порно", "казино", "мошенник", "наци",
		"террор", "нарко", "спам", "хуй", "пизд", "бля", "еба",
		"пидар", "пидор", "сука", "шлюх", "мраз", "гандон", "долбо",
		"залуп", "педик", "қотақ", "сігіл",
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

	if m.groqKey != "" {
		if res, ok := m.callOpenAICompat("groq", "https://api.groq.com/openai/v1/chat/completions", m.groqKey, "llama-3.3-70b-versatile", "username", clean, "", ""); ok {
			return res
		}
	}
	if m.openrouterKey != "" {
		if res, ok := m.callOpenAICompat("openrouter-qwen", "https://openrouter.ai/api/v1/chat/completions", m.openrouterKey, "qwen/qwen-2.5-72b-instruct", "username", clean, "", ""); ok {
			return res
		}
	}
	if m.deepseekKey != "" {
		if res, ok := m.callOpenAICompat("deepseek", "https://api.deepseek.com/chat/completions", m.deepseekKey, "deepseek-chat", "username", clean, "", ""); ok {
			return res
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
	if m.groqKey != "" {
		if res, ok := m.callOpenAICompat("groq-vision", "https://api.groq.com/openai/v1/chat/completions", m.groqKey, "meta-llama/llama-4-scout-17b-16e-instruct", "avatar", "", mimeType, b64); ok {
			return res
		}
	}
	if m.openrouterKey != "" {
		if res, ok := m.callOpenAICompat("openrouter-qwen-vl", "https://openrouter.ai/api/v1/chat/completions", m.openrouterKey, "qwen/qwen2.5-vl-72b-instruct", "avatar", "", mimeType, b64); ok {
			return res
		}
	}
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

func (m *Moderator) callOpenAICompat(provider, url, apiKey, model, kind, text, mimeType, b64 string) (models.ModerationResult, bool) {
	systemPrompt := `You are a strict safety moderator for SayMe, a psychological support social network. Reply ONLY with valid JSON: {"allowed": true/false, "reason": "short reason in Russian"}. Reject profanity, slurs (in Russian, Kazakh, English, or translit), hate, violence, NSFW/nudity, self-harm, or admin/moderator impersonation.`

	var userContent any
	if b64 != "" {
		userContent = []map[string]any{
			{"type": "text", "text": "Check this profile avatar image for safety."},
			{"type": "image_url", "image_url": map[string]string{"url": fmt.Sprintf("data:%s;base64,%s", mimeType, b64)}},
		}
	} else {
		userContent = "Check this " + kind + ": " + text
	}

	payload := map[string]any{
		"model": model,
		"messages": []map[string]any{
			{"role": "system", "content": systemPrompt},
			{"role": "user", "content": userContent},
		},
		"temperature":     0,
		"response_format": map[string]string{"type": "json_object"},
	}

	body, err := json.Marshal(payload)
	if err != nil {
		return models.ModerationResult{}, false
	}
	req, err := http.NewRequest(http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return models.ModerationResult{}, false
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+apiKey)

	resp, err := m.httpClient.Do(req)
	if err != nil {
		log.Printf("[AI:%s] request failed: %v", provider, err)
		return models.ModerationResult{}, false
	}
	defer resp.Body.Close()

	respBytes, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return models.ModerationResult{}, false
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		log.Printf("[AI:%s] HTTP %d: %s", provider, resp.StatusCode, string(respBytes))
		return models.ModerationResult{}, false
	}

	var oaiResp struct {
		Choices []struct {
			Message struct {
				Content string `json:"content"`
			} `json:"message"`
		} `json:"choices"`
	}
	if err := json.Unmarshal(respBytes, &oaiResp); err != nil || len(oaiResp.Choices) == 0 {
		log.Printf("[AI:%s] decode error: %v", provider, err)
		return models.ModerationResult{}, false
	}

	raw := oaiResp.Choices[0].Message.Content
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
		Source:  provider,
	}, true
}

func (m *Moderator) callGemini(kind, text, mimeType, b64 string) (models.ModerationResult, bool) {
	prompt := "You are a strict safety moderator for a psychological support social network. Reply ONLY with JSON: {\"allowed\": true/false, \"reason\": \"short reason in Russian\"}. Reject profanity, slurs (in Russian, Kazakh, English, or translit), hate, violence, NSFW, self-harm, or admin impersonation."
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
		"generationConfig": map[string]any{
			"responseMimeType": "application/json",
			"temperature":      0,
		},
	})
	if err != nil {
		return models.ModerationResult{}, false
	}

	url := "https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-flash-lite:generateContent"
	req, err := http.NewRequest(http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return models.ModerationResult{}, false
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("x-goog-api-key", m.geminiKey)

	resp, err := m.httpClient.Do(req)
	if err != nil {
		log.Printf("[AI] Gemini request failed: %v", err)
		return models.ModerationResult{}, false
	}
	defer resp.Body.Close()

	respBytes, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return models.ModerationResult{}, false
	}

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		log.Printf("[AI] Gemini HTTP %d: %s", resp.StatusCode, string(respBytes))
		return models.ModerationResult{}, false
	}

	var gResp struct {
		PromptFeedback struct {
			BlockReason string `json:"blockReason"`
		} `json:"promptFeedback"`
		Candidates []struct {
			FinishReason string `json:"finishReason"`
			Content      struct {
				Parts []struct {
					Text string `json:"text"`
				} `json:"parts"`
			} `json:"content"`
		} `json:"candidates"`
	}
	if err := json.Unmarshal(respBytes, &gResp); err != nil {
		log.Printf("[AI] Gemini decode error: %v", err)
		return models.ModerationResult{}, false
	}

	if gResp.PromptFeedback.BlockReason != "" {
		return models.ModerationResult{
			Allowed: false,
			Reason:  "ИИ-модерация: контент отклонён фильтром безопасности",
			Source:  "gemini-ai-safety",
		}, true
	}

	if len(gResp.Candidates) == 0 {
		return models.ModerationResult{}, false
	}
	if gResp.Candidates[0].FinishReason == "SAFETY" {
		return models.ModerationResult{
			Allowed: false,
			Reason:  "ИИ-модерация: недопустимый контент",
			Source:  "gemini-ai-safety",
		}, true
	}
	if len(gResp.Candidates[0].Content.Parts) == 0 {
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
