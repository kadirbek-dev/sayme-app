package handlers

import (
	"crypto/subtle"
	"encoding/json"
	"io"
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
	Store     *store.Store
	Auth      *auth.Service
	Moderator *ai.Moderator
	UploadDir string
	DevMode   bool
	AdminKey  string
}

func NewAPI(s *store.Store, a *auth.Service, m *ai.Moderator, uploadDir string, devMode bool, adminKey string) *API {
	return &API{
		Store:     s,
		Auth:      a,
		Moderator: m,
		UploadDir: uploadDir,
		DevMode:   devMode,
		AdminKey:  adminKey,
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
	writeJSON(w, http.StatusOK, map[string]string{
		"status":  "ok",
		"service": "sayme",
	})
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
	return api.Store.GetUserByID(userID)
}

func (api *API) setSessionCookie(w http.ResponseWriter, token string) {
	http.SetCookie(w, &http.Cookie{
		Name:     "sayme_session",
		Value:    token,
		Path:     "/",
		HttpOnly: true,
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
	if err := auth.SendVerificationEmail(email, code); err != nil {
		writeErr(w, http.StatusInternalServerError, "failed to send email")
		return
	}

	resp := map[string]any{"sent": true}
	if api.DevMode || (os.Getenv("SMTP_HOST") == "" && os.Getenv("RESEND_API_KEY") == "") {
		resp["devCode"] = code
	}
	writeJSON(w, http.StatusOK, resp)
}

// Register creates a regular user ("user") only; psychologists are promoted via admin endpoint.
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

	u := models.User{
		ID:           auth.RandomID("usr"),
		Email:        email,
		Username:     username,
		PasswordHash: hash,
		Role:         "user",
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
	api.setSessionCookie(w, token)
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
	token := api.Auth.SignToken(u.ID, 30*24*time.Hour)
	api.setSessionCookie(w, token)
	u.PasswordHash = ""
	writeJSON(w, http.StatusOK, map[string]any{"user": u, "token": token})
}

func (api *API) Logout(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, &http.Cookie{
		Name: "sayme_session", Value: "", Path: "/", HttpOnly: true, MaxAge: -1,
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
	if u.IsBanned {
		writeErr(w, http.StatusForbidden, "Аккаунт заблокирован / Аккаунт бұғатталған")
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
		writeJSON(w, http.StatusOK, api.Store.ListPosts(authorID))
		return
	}
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if u.IsBanned {
		writeErr(w, http.StatusForbidden, "Аккаунт заблокирован / Аккаунт бұғатталған")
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
	if u.IsBanned {
		writeErr(w, http.StatusForbidden, "Аккаунт заблокирован / Аккаунт бұғатталған")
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
	if u.IsBanned {
		writeErr(w, http.StatusForbidden, "Аккаунт заблокирован / Аккаунт бұғатталған")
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
		writeJSON(w, http.StatusOK, map[string]any{
			"filedByMe": api.Store.ListReportsByReporter(u.ID),
			"againstMe": api.Store.ListReportsAgainstUser(u.ID),
		})
		return
	}
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var req struct {
		TargetUserID string `json:"targetUserId"`
		TargetPostID string `json:"targetPostId"`
		Reason       string `json:"reason"`
		Details      string `json:"details"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid json")
		return
	}
	if req.TargetUserID == "" || strings.TrimSpace(req.Reason) == "" {
		writeErr(w, http.StatusBadRequest, "Выберите пользователя и причину / Пайдаланушы мен себепті таңдаңыз")
		return
	}
	if req.TargetUserID == u.ID {
		writeErr(w, http.StatusBadRequest, "Нельзя пожаловаться на себя / Өзіңізге шағымдануға болмайды")
		return
	}
	target, exists := api.Store.GetUserByID(req.TargetUserID)
	if !exists {
		writeErr(w, http.StatusNotFound, "target user not found")
		return
	}
	rep := models.Report{
		ID:               auth.RandomID("rep"),
		ReporterID:       u.ID,
		ReporterUsername: u.Username,
		TargetUserID:     target.ID,
		TargetUsername:   target.Username,
		TargetPostID:     req.TargetPostID,
		Reason:           strings.TrimSpace(req.Reason),
		Details:          strings.TrimSpace(req.Details),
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
	if api.AdminKey == "" {
		return false
	}
	given := r.Header.Get("X-Admin-Key")
	return subtle.ConstantTimeCompare([]byte(given), []byte(api.AdminKey)) == 1
}

// POST /api/admin/set-role (promote verified psychologists manually)
func (api *API) AdminSetRole(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if !api.isAdmin(r) {
		writeErr(w, http.StatusForbidden, "admin key required")
		return
	}
	var req struct {
		UserID string `json:"userId"`
		Role   string `json:"role"` // "user" or "psychologist"
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid json")
		return
	}
	if req.Role != "user" && req.Role != "psychologist" {
		writeErr(w, http.StatusBadRequest, "role must be user or psychologist")
		return
	}
	u, err := api.Store.SetUserRole(req.UserID, req.Role)
	if err != nil {
		writeErr(w, http.StatusNotFound, err.Error())
		return
	}
	u.PasswordHash = ""
	writeJSON(w, http.StatusOK, u)
}

// POST /api/admin/ban
func (api *API) AdminBan(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if !api.isAdmin(r) {
		writeErr(w, http.StatusForbidden, "admin key required")
		return
	}
	var req struct {
		UserID string `json:"userId"`
		Banned bool   `json:"banned"`
		Reason string `json:"reason"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid json")
		return
	}
	u, err := api.Store.SetUserBan(req.UserID, req.Banned, req.Reason)
	if err != nil {
		writeErr(w, http.StatusNotFound, err.Error())
		return
	}
	u.PasswordHash = ""
	writeJSON(w, http.StatusOK, u)
}
