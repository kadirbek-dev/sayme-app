package models

import "time"

type User struct {
	ID           string    `json:"id"`
	Email        string    `json:"email"`
	Username     string    `json:"username"`
	PasswordHash string    `json:"passwordHash"`
	Role         string    `json:"role"` // "user", "psychologist", or "admin"
	Bio          string    `json:"bio"`
	AvatarURL    string    `json:"avatarUrl"`
	Language     string    `json:"language"` // "ru" or "kk"
	Theme        string    `json:"theme"`    // "light-pink" or "dark-pink"
	IsBanned     bool      `json:"isBanned"`
	UnderReview  bool      `json:"underReview"`
	BanReason    string    `json:"banReason,omitempty"`
	Strikes      int       `json:"strikes"`
	BlockedIDs   []string  `json:"blockedIds,omitempty"`
	CreatedAt    time.Time `json:"createdAt"`
}

type PublicUser struct {
	ID          string    `json:"id"`
	Username    string    `json:"username"`
	Role        string    `json:"role"`
	Bio         string    `json:"bio"`
	AvatarURL   string    `json:"avatarUrl"`
	IsBanned    bool      `json:"isBanned"`
	UnderReview bool      `json:"underReview"`
	Strikes     int       `json:"strikes"`
	IsBlocked   bool      `json:"isBlocked,omitempty"`
	CreatedAt   time.Time `json:"createdAt"`
}

func (u User) Public() PublicUser {
	return PublicUser{
		ID:          u.ID,
		Username:    u.Username,
		Role:        u.Role,
		Bio:         u.Bio,
		AvatarURL:   u.AvatarURL,
		IsBanned:    u.IsBanned,
		UnderReview: u.UnderReview,
		Strikes:     u.Strikes,
		CreatedAt:   u.CreatedAt,
	}
}

type Reply struct {
	ID             string    `json:"id"`
	AuthorID       string    `json:"authorId"`
	AuthorUsername string    `json:"authorUsername"`
	AuthorRole     string    `json:"authorRole"`
	AuthorAvatar   string    `json:"authorAvatar"`
	Content        string    `json:"content"`
	CreatedAt      time.Time `json:"createdAt"`
}

type Post struct {
	ID             string    `json:"id"`
	AuthorID       string    `json:"authorId"`
	AuthorUsername string    `json:"authorUsername"`
	AuthorRole     string    `json:"authorRole"`
	AuthorAvatar   string    `json:"authorAvatar"`
	Content        string    `json:"content"`
	ImageURL       string    `json:"imageUrl,omitempty"`
	Likes          []string  `json:"likes"`
	Replies        []Reply   `json:"replies"`
	CreatedAt      time.Time `json:"createdAt"`
}

type ChatMessage struct {
	ID        string    `json:"id"`
	FromID    string    `json:"fromId"`
	ToID      string    `json:"toId"`
	Cipher    string    `json:"cipher,omitempty"`
	IV        string    `json:"iv,omitempty"`
	Content   string    `json:"content,omitempty"`
	CreatedAt time.Time `json:"createdAt"`
}

type Report struct {
	ID               string    `json:"id"`
	ReporterID       string    `json:"reporterId"`
	ReporterUsername string    `json:"reporterUsername"`
	TargetUserID     string    `json:"targetUserId"`
	TargetUsername   string    `json:"targetUsername"`
	TargetPostID     string    `json:"targetPostId,omitempty"`
	Reason           string    `json:"reason"`
	Details          string    `json:"details"`
	ScreenshotURL    string    `json:"screenshotUrl"`
	Status           string    `json:"status"` // "pending", "reviewed", "action_taken"
	CreatedAt        time.Time `json:"createdAt"`
}

type EmailCode struct {
	Email     string    `json:"email"`
	Code      string    `json:"code"`
	ExpiresAt time.Time `json:"expiresAt"`
}

type ModerationResult struct {
	Allowed bool   `json:"allowed"`
	Reason  string `json:"reason"`
	Source  string `json:"source"`
}
