package handlers

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"log"
	"math/rand"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"sayme/internal/ai"
	"sayme/internal/auth"
	"sayme/internal/models"
	"sayme/internal/store"
)

type API struct {
	Store      *store.Store
	Auth       *auth.Service
	Moderator  *ai.Moderator
	UploadDir  string
	DevMode    bool
	AdminKey   string
	AdminEmail string
}

func NewAPI(s *store.Store, a *auth.Service, m *ai.Moderator, uploadDir string, devMode bool, adminKey, adminEmail string) *API {
	return &API{
		Store:      s,
		Auth:       a,
		Moderator:  m,
		UploadDir:  uploadDir,
		DevMode:    devMode,
		AdminKey:   adminKey,
		AdminEmail: strings.ToLower(strings.TrimSpace(adminEmail)),
	}
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

func (api *API) Health(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"status":     "ok",
		"service":    "sayme",
		"aiProvider": api.Moderator.ActiveProvider(),
		"devMode":    api.DevMode,
	})
}

func (api *API) AdminAITest(w http.ResponseWriter, r *http.Request) {
	if !api.isAdmin(r) {
		writeErr(w, http.StatusForbidden, "admin access required")
		return
	}
	prov, ok, detail := api.Moderator.TestConnection()
	writeJSON(w, http.StatusOK, map[string]any{
		"provider": prov,
		"ok":       ok,
		"detail":   detail,
	})
}

func (api *API) applyAdminEmailIfMatch(u models.User) models.User {
	if api.AdminEmail != "" && strings.ToLower(u.Email) == api.AdminEmail && u.Role != "admin" {
		u.Role = "admin"
		_ = api.Store.UpdateUser(u)
	}
	return u
}

func (api *API) currentUser(r *http.Request) (models.User, bool) {
	token := ""
	if c, err := r.Cookie("sayme_session"); err == nil {
		token = c.Value
	}
	if token == "" {
		hdr := r.Header.Get("Authorization")
		if strings.HasPrefix(hdr, "Bearer ") {
			token = strings.TrimPrefix(hdr, "Bearer ")
		}
	}
	if token == "" {
		return models.User{}, false
	}
	userID, err := api.Auth.VerifyToken(token)
	if err != nil {
		return models.User{}, false
	}
	u, ok := api.Store.GetUserByID(userID)
	if !ok {
		return models.User{}, false
	}
	return api.applyAdminEmailIfMatch(u), true
}

func (api *API) isRestricted(u models.User) (bool, string) {
	if u.IsBanned {
		return true, "Аккаунт заблокирован / Аккаунт бұғатталған"
	}
	if u.UnderReview {
		return true, "Аккаунт на проверке после 3 жалоб / Аккаунт 3 шағымнан кейін тексерісте"
	}
	return false, ""
}

func isHTTPSRequest(r *http.Request) bool {
	return r.TLS != nil || strings.EqualFold(strings.TrimSpace(r.Header.Get("X-Forwarded-Proto")), "https")
}

func (api *API) setSessionCookie(w http.ResponseWriter, r *http.Request, token string) {
	http.SetCookie(w, &http.Cookie{
		Name:     "sayme_session",
		Value:    token,
		Path:     "/",
		HttpOnly: true,
		Secure:   isHTTPSRequest(r),
		SameSite: http.SameSiteLaxMode,
		MaxAge:   int((30 * 24 * time.Hour).Seconds()),
	})
}

func (api *API) SendEmailCode(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var req struct {
		Email string `json:"email"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid json")
		return
	}
	email := strings.ToLower(strings.TrimSpace(req.Email))
	if !strings.Contains(email, "@") || !strings.Contains(email, ".") {
		writeErr(w, http.StatusBadRequest, "Введите корректный email / Дұрыс email енгізіңіз")
		return
	}
	if _, exists := api.Store.GetUserByEmail(email); exists {
		writeErr(w, http.StatusConflict, "Этот email уже зарегистрирован / Бұл email тіркелген")
		return
	}

	code := auth.GenerateEmailCode()
	if err := api.Store.SaveEmailCode(email, code, 15*time.Minute); err != nil {
		writeErr(w, http.StatusInternalServerError, "failed to save code")
		return
	}
	resp := map[string]any{"sent": true}
	if api.DevMode {
		log.Printf("[DEV_MODE] Skipping external email; verification code for %s: %s", email, code)
		resp["devCode"] = code
		resp["mode"] = "dev"
		writeJSON(w, http.StatusOK, resp)
		return
	}

	if err := auth.SendVerificationEmail(email, code); err != nil {
		// If Resend is still in sandbox mode (no custom RESEND_FROM domain), fall back to test code so any tester can register.
		if errors.Is(err, auth.ErrResendSandbox) && strings.TrimSpace(os.Getenv("RESEND_FROM")) == "" {
			log.Printf("[SANDBOX FALLBACK] Resend 403 for %s; returning devCode for testing", email)
			resp["devCode"] = code
			resp["mode"] = "sandbox_fallback"
			writeJSON(w, http.StatusOK, resp)
			return
		}
		writeErr(w, http.StatusInternalServerError, "failed to send email: "+err.Error())
		return
	}

	if os.Getenv("SMTP_HOST") == "" && os.Getenv("RESEND_API_KEY") == "" {
		resp["devCode"] = code
	}
	writeJSON(w, http.StatusOK, resp)
}

func (api *API) Register(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var req struct {
		Email    string `json:"email"`
		Code     string `json:"code"`
		Username string `json:"username"`
		Password string `json:"password"`
		Language string `json:"language"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid json")
		return
	}

	email := strings.ToLower(strings.TrimSpace(req.Email))
	if !api.Store.VerifyEmailCode(email, req.Code) {
		writeErr(w, http.StatusBadRequest, "Неверный или просроченный код / Код қате немесе мерзімі өткен")
		return
	}
	if len(req.Password) < 6 {
		writeErr(w, http.StatusBadRequest, "Пароль минимум 6 символов / Құпия сөз кемінде 6 таңба")
		return
	}

	username := strings.TrimSpace(req.Username)
	mod := api.Moderator.CheckUsername(username)
	if !mod.Allowed {
		writeErr(w, http.StatusBadRequest, mod.Reason)
		return
	}
	if api.Store.UsernameTaken(username, "") {
		writeErr(w, http.StatusConflict, "Юзернейм уже занят / Бұл лақап ат бос емес")
		return
	}

	hash, err := auth.HashPassword(req.Password)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "hash error")
		return
	}

	lang := "ru"
	if req.Language == "kk" {
		lang = "kk"
	}

	role := "user"
	if api.AdminEmail != "" && email == api.AdminEmail {
		role = "admin"
	}

	u := models.User{
		ID:           auth.RandomID("usr"),
		Email:        email,
		Username:     username,
		PasswordHash: hash,
		Role:         role,
		Bio:          "",
		Language:     lang,
		Theme:        "light-pink",
		CreatedAt:    time.Now(),
	}
	if err := api.Store.CreateUser(u); err != nil {
		writeErr(w, http.StatusInternalServerError, "failed to create user")
		return
	}

	token := api.Auth.SignToken(u.ID, 30*24*time.Hour)
	api.setSessionCookie(w, r, token)
	u.PasswordHash = ""
	writeJSON(w, http.StatusCreated, map[string]any{"user": u, "token": token})
}

func (api *API) Login(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var req struct {
		Email    string `json:"email"`
		Password string `json:"password"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid json")
		return
	}
	u, ok := api.Store.GetUserByEmail(req.Email)
	if !ok || !auth.VerifyPassword(req.Password, u.PasswordHash) {
		writeErr(w, http.StatusUnauthorized, "Неверный email или пароль / Email немесе құпия сөз қате")
		return
	}
	u = api.applyAdminEmailIfMatch(u)
	token := api.Auth.SignToken(u.ID, 30*24*time.Hour)
	api.setSessionCookie(w, r, token)
	u.PasswordHash = ""
	writeJSON(w, http.StatusOK, map[string]any{"user": u, "token": token})
}

func (api *API) Logout(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, &http.Cookie{
		Name: "sayme_session", Value: "", Path: "/", HttpOnly: true, Secure: isHTTPSRequest(r), SameSite: http.SameSiteLaxMode, MaxAge: -1,
	})
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (api *API) Me(w http.ResponseWriter, r *http.Request) {
	u, ok := api.currentUser(r)
	if !ok {
		writeErr(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	u.PasswordHash = ""
	writeJSON(w, http.StatusOK, u)
}

func (api *API) UpdateSettings(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPut {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	u, ok := api.currentUser(r)
	if !ok {
		writeErr(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	var req struct {
		Language string `json:"language"`
		Theme    string `json:"theme"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid json")
		return
	}
	if req.Language == "ru" || req.Language == "kk" {
		u.Language = req.Language
	}
	if req.Theme == "light-pink" || req.Theme == "dark-pink" {
		u.Theme = req.Theme
	}
	if err := api.Store.UpdateUser(u); err != nil {
		writeErr(w, http.StatusInternalServerError, "failed to update settings")
		return
	}
	u.PasswordHash = ""
	writeJSON(w, http.StatusOK, u)
}

func (api *API) UpdateProfile(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPut && r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	u, ok := api.currentUser(r)
	if !ok {
		writeErr(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	if blocked, msg := api.isRestricted(u); blocked {
		writeErr(w, http.StatusForbidden, msg)
		return
	}
	if err := r.ParseMultipartForm(8 << 20); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid form data")
		return
	}

	var modNotes []string
	newUsername := strings.TrimSpace(r.FormValue("username"))
	if newUsername != "" && newUsername != u.Username {
		mod := api.Moderator.CheckUsername(newUsername)
		if !mod.Allowed {
			writeErr(w, http.StatusUnprocessableEntity, mod.Reason)
			return
		}
		if api.Store.UsernameTaken(newUsername, u.ID) {
			writeErr(w, http.StatusConflict, "Юзернейм уже занят / Бұл лақап ат бос емес")
			return
		}
		u.Username = newUsername
		modNotes = append(modNotes, "username:"+mod.Source)
	}

	if bio := r.FormValue("bio"); bio != "" || r.Form.Has("bio") {
		cleanBio := strings.TrimSpace(bio)
		if len(cleanBio) > 220 {
			cleanBio = cleanBio[:220]
		}
		u.Bio = cleanBio
	}

	file, header, err := r.FormFile("avatar")
	if err == nil {
		defer file.Close()
		imgBytes, readErr := io.ReadAll(io.LimitReader(file, 6<<20))
		if readErr != nil {
			writeErr(w, http.StatusBadRequest, "failed to read avatar")
			return
		}
		mimeType := http.DetectContentType(imgBytes)
		mod := api.Moderator.CheckAvatar(imgBytes, mimeType)
		if !mod.Allowed {
			writeErr(w, http.StatusUnprocessableEntity, mod.Reason)
			return
		}
		ext := ".jpg"
		if strings.Contains(mimeType, "png") {
			ext = ".png"
		} else if strings.Contains(mimeType, "webp") {
			ext = ".webp"
		} else if origExt := filepath.Ext(header.Filename); origExt != "" {
			ext = origExt
		}
		filename := auth.RandomID("av") + ext
		if err := os.WriteFile(filepath.Join(api.UploadDir, filename), imgBytes, 0o644); err != nil {
			writeErr(w, http.StatusInternalServerError, "failed to store avatar")
			return
		}
		u.AvatarURL = "/uploads/" + filename
		modNotes = append(modNotes, "avatar:"+mod.Source)
	}

	if err := api.Store.UpdateUser(u); err != nil {
		writeErr(w, http.StatusInternalServerError, "failed to save profile")
		return
	}
	u.PasswordHash = ""
	writeJSON(w, http.StatusOK, map[string]any{"user": u, "moderation": modNotes})
}

func (api *API) ListUsers(w http.ResponseWriter, r *http.Request) {
	u, ok := api.currentUser(r)
	if !ok {
		writeErr(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	writeJSON(w, http.StatusOK, api.Store.ListUsers(u.ID))
}

func (api *API) Posts(w http.ResponseWriter, r *http.Request) {
	u, ok := api.currentUser(r)
	if !ok {
		writeErr(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	if r.Method == http.MethodGet {
		authorID := r.URL.Query().Get("authorId")
		posts := api.Store.ListPostsForViewer(u.ID, authorID)
		if authorID == "" && r.URL.Query().Get("shuffle") != "0" && len(posts) > 1 {
			rand.Shuffle(len(posts), func(i, j int) {
				posts[i], posts[j] = posts[j], posts[i]
			})
		}
		writeJSON(w, http.StatusOK, posts)
		return
	}
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if blocked, msg := api.isRestricted(u); blocked {
		writeErr(w, http.StatusForbidden, msg)
		return
	}
	if err := r.ParseMultipartForm(10 << 20); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid multipart form")
		return
	}
	content := strings.TrimSpace(r.FormValue("content"))
	if content == "" {
		writeErr(w, http.StatusBadRequest, "Напишите мысль / Ойыңызды жазыңыз")
		return
	}

	imageURL := ""
	file, _, err := r.FormFile("image")
	if err == nil {
		defer file.Close()
		imgBytes, readErr := io.ReadAll(io.LimitReader(file, 8<<20))
		if readErr != nil {
			writeErr(w, http.StatusBadRequest, "failed to read image")
			return
		}
		mimeType := http.DetectContentType(imgBytes)
		if !strings.HasPrefix(mimeType, "image/") {
			writeErr(w, http.StatusBadRequest, "Только изображения / Тек суреттер рұқсат етілген")
			return
		}
		ext := ".jpg"
		if strings.Contains(mimeType, "png") {
			ext = ".png"
		} else if strings.Contains(mimeType, "webp") {
			ext = ".webp"
		}
		filename := auth.RandomID("post") + ext
		if err := os.WriteFile(filepath.Join(api.UploadDir, filename), imgBytes, 0o644); err != nil {
			writeErr(w, http.StatusInternalServerError, "failed to save image")
			return
		}
		imageURL = "/uploads/" + filename
	}

	post := models.Post{
		ID:             auth.RandomID("pst"),
		AuthorID:       u.ID,
		AuthorUsername: u.Username,
		AuthorRole:     u.Role,
		AuthorAvatar:   u.AvatarURL,
		Content:        content,
		ImageURL:       imageURL,
		Likes:          []string{},
		Replies:        []models.Reply{},
		CreatedAt:      time.Now(),
	}
	if err := api.Store.CreatePost(post); err != nil {
		writeErr(w, http.StatusInternalServerError, "failed to create post")
		return
	}
	writeJSON(w, http.StatusCreated, post)
}

func (api *API) ToggleLike(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	u, ok := api.currentUser(r)
	if !ok {
		writeErr(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	var req struct {
		PostID string `json:"postId"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid json")
		return
	}
	post, err := api.Store.ToggleLike(req.PostID, u.ID)
	if err != nil {
		writeErr(w, http.StatusNotFound, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, post)
}

func (api *API) AddReply(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	u, ok := api.currentUser(r)
	if !ok {
		writeErr(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	if blocked, msg := api.isRestricted(u); blocked {
		writeErr(w, http.StatusForbidden, msg)
		return
	}
	var req struct {
		PostID  string `json:"postId"`
		Content string `json:"content"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid json")
		return
	}
	content := strings.TrimSpace(req.Content)
	if content == "" {
		writeErr(w, http.StatusBadRequest, "empty reply")
		return
	}
	rep := models.Reply{
		ID:             auth.RandomID("rep"),
		AuthorID:       u.ID,
		AuthorUsername: u.Username,
		AuthorRole:     u.Role,
		AuthorAvatar:   u.AvatarURL,
		Content:        content,
		CreatedAt:      time.Now(),
	}
	post, err := api.Store.AddReply(req.PostID, rep)
	if err != nil {
		writeErr(w, http.StatusNotFound, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, post)
}

func (api *API) Chats(w http.ResponseWriter, r *http.Request) {
	u, ok := api.currentUser(r)
	if !ok {
		writeErr(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	if r.Method == http.MethodGet {
		peerID := r.URL.Query().Get("peerId")
		if peerID == "" {
			writeErr(w, http.StatusBadRequest, "peerId required")
			return
		}
		writeJSON(w, http.StatusOK, api.Store.ListMessages(u.ID, peerID))
		return
	}
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if blocked, msg := api.isRestricted(u); blocked {
		writeErr(w, http.StatusForbidden, msg)
		return
	}
	var req struct {
		ToID    string `json:"toId"`
		Cipher  string `json:"cipher"`
		IV      string `json:"iv"`
		Content string `json:"content"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid json")
		return
	}
	if req.ToID == "" || (strings.TrimSpace(req.Cipher) == "" && strings.TrimSpace(req.Content) == "") {
		writeErr(w, http.StatusBadRequest, "toId and encrypted payload required")
		return
	}
	if api.Store.IsBlockedBetween(u.ID, req.ToID) {
		writeErr(w, http.StatusForbidden, "Пользователь заблокирован / Пайдаланушы бұғатталған")
		return
	}
	msg := models.ChatMessage{
		ID:        auth.RandomID("msg"),
		FromID:    u.ID,
		ToID:      req.ToID,
		Cipher:    req.Cipher,
		IV:        req.IV,
		Content:   strings.TrimSpace(req.Content),
		CreatedAt: time.Now(),
	}
	if err := api.Store.AddMessage(msg); err != nil {
		writeErr(w, http.StatusInternalServerError, "failed to send message")
		return
	}
	writeJSON(w, http.StatusCreated, msg)
}

func (api *API) Reports(w http.ResponseWriter, r *http.Request) {
	u, ok := api.currentUser(r)
	if !ok {
		writeErr(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	if r.Method == http.MethodGet {
		resp := map[string]any{
			"filedByMe": api.Store.ListReportsByReporter(u.ID),
			"againstMe": api.Store.ListReportsAgainstUser(u.ID),
		}
		if u.Role == "admin" {
			resp["allReports"] = api.Store.ListAllReports()
		}
		writeJSON(w, http.StatusOK, resp)
		return
	}
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}

	if err := r.ParseMultipartForm(10 << 20); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid multipart form")
		return
	}

	targetUserID := strings.TrimSpace(r.FormValue("targetUserId"))
	reason := strings.TrimSpace(r.FormValue("reason"))
	details := strings.TrimSpace(r.FormValue("details"))
	targetPostID := strings.TrimSpace(r.FormValue("targetPostId"))

	if targetUserID == "" || reason == "" {
		writeErr(w, http.StatusBadRequest, "Выберите пользователя и причину / Пайдаланушы мен себепті таңдаңыз")
		return
	}
	if targetUserID == u.ID {
		writeErr(w, http.StatusBadRequest, "Нельзя пожаловаться на себя / Өзіңізге шағымдануға болмайды")
		return
	}
	target, exists := api.Store.GetUserByID(targetUserID)
	if !exists {
		writeErr(w, http.StatusNotFound, "target user not found")
		return
	}

	// Screenshot is mandatory for reports
	file, _, err := r.FormFile("screenshot")
	if err != nil {
		writeErr(w, http.StatusBadRequest, "Прикрепите скриншот нарушения / Бұзушылық скриншотын тіркеңіз")
		return
	}
	defer file.Close()

	imgBytes, readErr := io.ReadAll(io.LimitReader(file, 8<<20))
	if readErr != nil {
		writeErr(w, http.StatusBadRequest, "failed to read screenshot")
		return
	}
	mimeType := http.DetectContentType(imgBytes)
	if !strings.HasPrefix(mimeType, "image/") {
		writeErr(w, http.StatusBadRequest, "Скриншот должен быть изображением / Скриншот сурет болуы тиіс")
		return
	}
	ext := ".jpg"
	if strings.Contains(mimeType, "png") {
		ext = ".png"
	} else if strings.Contains(mimeType, "webp") {
		ext = ".webp"
	}
	filename := auth.RandomID("rep") + ext
	if err := os.WriteFile(filepath.Join(api.UploadDir, filename), imgBytes, 0o644); err != nil {
		writeErr(w, http.StatusInternalServerError, "failed to save screenshot")
		return
	}

	rep := models.Report{
		ID:               auth.RandomID("rep"),
		ReporterID:       u.ID,
		ReporterUsername: u.Username,
		TargetUserID:     target.ID,
		TargetUsername:   target.Username,
		TargetPostID:     targetPostID,
		Reason:           reason,
		Details:          details,
		ScreenshotURL:    "/uploads/" + filename,
		Status:           "pending",
		CreatedAt:        time.Now(),
	}
	if err := api.Store.CreateReport(rep); err != nil {
		writeErr(w, http.StatusInternalServerError, "failed to submit report")
		return
	}
	writeJSON(w, http.StatusCreated, rep)
}

func (api *API) isAdmin(r *http.Request) bool {
	if u, ok := api.currentUser(r); ok && u.Role == "admin" {
		return true
	}
	if api.AdminKey == "" {
		return false
	}
	given := r.Header.Get("X-Admin-Key")
	return subtle.ConstantTimeCompare([]byte(given), []byte(api.AdminKey)) == 1
}

// POST /api/admin/action (ban, clear_review, make_psychologist, make_user)
func (api *API) AdminAction(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if !api.isAdmin(r) {
		writeErr(w, http.StatusForbidden, "admin access required")
		return
	}
	var req struct {
		UserID string `json:"userId"`
		Action string `json:"action"` // "ban", "clear_review", "make_psychologist", "make_user"
		Reason string `json:"reason"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid json")
		return
	}

	var u models.User
	var err error
	switch req.Action {
	case "ban":
		reason := req.Reason
		if reason == "" {
			reason = "Заблокирован администратором / Әкімші бұғаттады"
		}
		u, err = api.Store.SetUserBan(req.UserID, true, reason)
	case "unban":
		u, err = api.Store.SetUserBan(req.UserID, false, "")
	case "clear_review":
		u, err = api.Store.ClearReview(req.UserID)
	case "make_psychologist":
		u, err = api.Store.SetUserRole(req.UserID, "psychologist")
	case "make_user":
		u, err = api.Store.SetUserRole(req.UserID, "user")
	default:
		writeErr(w, http.StatusBadRequest, "unknown action")
		return
	}
	if err != nil {
		writeErr(w, http.StatusNotFound, err.Error())
		return
	}
	u.PasswordHash = ""
	writeJSON(w, http.StatusOK, u)
}

func (api *API) BlockUser(w http.ResponseWriter, r *http.Request) {
	u, ok := api.currentUser(r)
	if !ok {
		writeErr(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	switch r.Method {
	case http.MethodPost:
		var req struct {
			UserID string `json:"userId"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil || strings.TrimSpace(req.UserID) == "" {
			writeErr(w, http.StatusBadRequest, "userId required")
			return
		}
		if req.UserID == u.ID {
			writeErr(w, http.StatusBadRequest, "Нельзя заблокировать себя / Өзіңізді бұғаттауға болмайды")
			return
		}
		if err := api.Store.BlockUser(u.ID, req.UserID); err != nil {
			writeErr(w, http.StatusNotFound, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "blocked": true})
	case http.MethodDelete:
		targetID := strings.TrimSpace(r.URL.Query().Get("userId"))
		if targetID == "" {
			writeErr(w, http.StatusBadRequest, "userId required")
			return
		}
		if err := api.Store.UnblockUser(u.ID, targetID); err != nil {
			writeErr(w, http.StatusNotFound, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "blocked": false})
	default:
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

func (api *API) BlockedUsers(w http.ResponseWriter, r *http.Request) {
	u, ok := api.currentUser(r)
	if !ok {
		writeErr(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	writeJSON(w, http.StatusOK, api.Store.ListBlockedUsers(u.ID))
}

func (api *API) DeleteAccount(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost && r.Method != http.MethodDelete {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	u, ok := api.currentUser(r)
	if !ok {
		writeErr(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	var req struct {
		Password string `json:"password"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || strings.TrimSpace(req.Password) == "" {
		writeErr(w, http.StatusBadRequest, "Введите пароль для подтверждения / Растау үшін құпия сөзді енгізіңіз")
		return
	}
	if !auth.VerifyPassword(req.Password, u.PasswordHash) {
		writeErr(w, http.StatusUnauthorized, "Неверный пароль / Құпия сөз қате")
		return
	}
	if err := api.Store.DeleteUserAccount(u.ID); err != nil {
		writeErr(w, http.StatusInternalServerError, "failed to delete account")
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name: "sayme_session", Value: "", Path: "/", HttpOnly: true, Secure: isHTTPSRequest(r), SameSite: http.SameSiteLaxMode, MaxAge: -1,
	})
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}
