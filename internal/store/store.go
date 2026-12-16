package store

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"sayme/internal/models"
)

type DB struct {
	Users      map[string]models.User      `json:"users"`
	EmailCodes map[string]models.EmailCode `json:"emailCodes"`
	Posts      []models.Post               `json:"posts"`
	Messages   []models.ChatMessage        `json:"messages"`
	Reports    []models.Report             `json:"reports"`
}

type Store struct {
	mu       sync.RWMutex
	filePath string
	db       DB
}

func New(filePath string) (*Store, error) {
	if err := os.MkdirAll(filepath.Dir(filePath), 0o755); err != nil {
		return nil, err
	}
	s := &Store{
		filePath: filePath,
		db: DB{
			Users:      make(map[string]models.User),
			EmailCodes: make(map[string]models.EmailCode),
			Posts:      []models.Post{},
			Messages:   []models.ChatMessage{},
			Reports:    []models.Report{},
		},
	}

	if data, err := os.ReadFile(filePath); err == nil && len(data) > 0 {
		if err := json.Unmarshal(data, &s.db); err != nil {
			return nil, err
		}
		if s.db.Users == nil {
			s.db.Users = make(map[string]models.User)
		}
		if s.db.EmailCodes == nil {
			s.db.EmailCodes = make(map[string]models.EmailCode)
		}
	} else {
		if err := s.saveLocked(); err != nil {
			return nil, err
		}
	}
	return s, nil
}

func (s *Store) saveLocked() error {
	data, err := json.MarshalIndent(s.db, "", "  ")
	if err != nil {
		return err
	}
	tmp := s.filePath + ".tmp"
	if err := os.WriteFile(tmp, data, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, s.filePath)
}

func (s *Store) SaveEmailCode(email, code string, ttl time.Duration) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	clean := strings.ToLower(strings.TrimSpace(email))
	s.db.EmailCodes[clean] = models.EmailCode{
		Email:     clean,
		Code:      code,
		ExpiresAt: time.Now().Add(ttl),
	}
	return s.saveLocked()
}

func (s *Store) VerifyEmailCode(email, code string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	clean := strings.ToLower(strings.TrimSpace(email))
	rec, ok := s.db.EmailCodes[clean]
	if !ok {
		return false
	}
	if time.Now().After(rec.ExpiresAt) {
		delete(s.db.EmailCodes, clean)
		_ = s.saveLocked()
		return false
	}
	if rec.Code != strings.TrimSpace(code) {
		return false
	}
	delete(s.db.EmailCodes, clean)
	_ = s.saveLocked()
	return true
}

func (s *Store) GetUserByID(id string) (models.User, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	u, ok := s.db.Users[id]
	return u, ok
}

func (s *Store) GetUserByEmail(email string) (models.User, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	clean := strings.ToLower(strings.TrimSpace(email))
	for _, u := range s.db.Users {
		if strings.ToLower(u.Email) == clean {
			return u, true
		}
	}
	return models.User{}, false
}

func (s *Store) UsernameTaken(username, excludeUserID string) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	clean := strings.ToLower(strings.TrimSpace(username))
	for _, u := range s.db.Users {
		if u.ID != excludeUserID && strings.ToLower(u.Username) == clean {
			return true
		}
	}
	return false
}

func (s *Store) CreateUser(u models.User) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.db.Users[u.ID]; exists {
		return errors.New("user already exists")
	}
	s.db.Users[u.ID] = u
	return s.saveLocked()
}

func (s *Store) UpdateUser(u models.User) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.db.Users[u.ID]; !exists {
		return errors.New("user not found")
	}
	s.db.Users[u.ID] = u
	for i := range s.db.Posts {
		if s.db.Posts[i].AuthorID == u.ID {
			s.db.Posts[i].AuthorUsername = u.Username
			s.db.Posts[i].AuthorRole = u.Role
			s.db.Posts[i].AuthorAvatar = u.AvatarURL
		}
		for j := range s.db.Posts[i].Replies {
			if s.db.Posts[i].Replies[j].AuthorID == u.ID {
				s.db.Posts[i].Replies[j].AuthorUsername = u.Username
				s.db.Posts[i].Replies[j].AuthorRole = u.Role
				s.db.Posts[i].Replies[j].AuthorAvatar = u.AvatarURL
			}
		}
	}
	return s.saveLocked()
}

func (s *Store) SetUserRole(userID, role string) (models.User, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	u, ok := s.db.Users[userID]
	if !ok {
		return models.User{}, errors.New("user not found")
	}
	u.Role = role
	s.db.Users[userID] = u
	for i := range s.db.Posts {
		if s.db.Posts[i].AuthorID == u.ID {
			s.db.Posts[i].AuthorRole = role
		}
	}
	if err := s.saveLocked(); err != nil {
		return models.User{}, err
	}
	return u, nil
}

func (s *Store) SetUserBan(userID string, banned bool, reason string) (models.User, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	u, ok := s.db.Users[userID]
	if !ok {
		return models.User{}, errors.New("user not found")
	}
	u.IsBanned = banned
	u.UnderReview = false
	u.BanReason = reason
	if !banned {
		u.Strikes = 0
		u.BanReason = ""
	}
	s.db.Users[userID] = u
	if err := s.saveLocked(); err != nil {
		return models.User{}, err
	}
	return u, nil
}

func (s *Store) ClearReview(userID string) (models.User, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	u, ok := s.db.Users[userID]
	if !ok {
		return models.User{}, errors.New("user not found")
	}
	u.UnderReview = false
	u.IsBanned = false
	u.Strikes = 0
	u.BanReason = ""
	s.db.Users[userID] = u
	for i := range s.db.Reports {
		if s.db.Reports[i].TargetUserID == userID && s.db.Reports[i].Status == "pending" {
			s.db.Reports[i].Status = "reviewed"
		}
	}
	if err := s.saveLocked(); err != nil {
		return models.User{}, err
	}
	return u, nil
}

func (s *Store) ListUsers(excludeID string) []models.PublicUser {
	s.mu.RLock()
	defer s.mu.RUnlock()
	blockedSet := make(map[string]bool)
	if viewer, ok := s.db.Users[excludeID]; ok {
		for _, bid := range viewer.BlockedIDs {
			blockedSet[bid] = true
		}
	}
	out := make([]models.PublicUser, 0, len(s.db.Users))
	for _, u := range s.db.Users {
		if u.ID == excludeID {
			continue
		}
		pub := u.Public()
		pub.IsBlocked = blockedSet[u.ID]
		out = append(out, pub)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].UnderReview != out[j].UnderReview {
			return out[i].UnderReview
		}
		if out[i].Role != out[j].Role {
			return out[i].Role == "psychologist"
		}
		return out[i].Username < out[j].Username
	})
	return out
}

func (s *Store) ListPosts(authorID string) []models.Post {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]models.Post, 0, len(s.db.Posts))
	for _, p := range s.db.Posts {
		if authorID != "" && p.AuthorID != authorID {
			continue
		}
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].CreatedAt.After(out[j].CreatedAt)
	})
	return out
}

func (s *Store) CreatePost(p models.Post) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.db.Posts = append([]models.Post{p}, s.db.Posts...)
	return s.saveLocked()
}

func (s *Store) ToggleLike(postID, userID string) (models.Post, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.db.Posts {
		if s.db.Posts[i].ID == postID {
			likes := s.db.Posts[i].Likes
			found := -1
			for idx, id := range likes {
				if id == userID {
					found = idx
					break
				}
			}
			if found >= 0 {
				s.db.Posts[i].Likes = append(likes[:found], likes[found+1:]...)
			} else {
				s.db.Posts[i].Likes = append(likes, userID)
			}
			err := s.saveLocked()
			return s.db.Posts[i], err
		}
	}
	return models.Post{}, errors.New("post not found")
}

func (s *Store) AddReply(postID string, reply models.Reply) (models.Post, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.db.Posts {
		if s.db.Posts[i].ID == postID {
			s.db.Posts[i].Replies = append(s.db.Posts[i].Replies, reply)
			err := s.saveLocked()
			return s.db.Posts[i], err
		}
	}
	return models.Post{}, errors.New("post not found")
}

func (s *Store) ListMessages(userA, userB string) []models.ChatMessage {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]models.ChatMessage, 0)
	for _, m := range s.db.Messages {
		if (m.FromID == userA && m.ToID == userB) || (m.FromID == userB && m.ToID == userA) {
			out = append(out, m)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].CreatedAt.Before(out[j].CreatedAt)
	})
	return out
}

func (s *Store) AddMessage(msg models.ChatMessage) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.db.Messages = append(s.db.Messages, msg)
	return s.saveLocked()
}

// CreateReport saves a report with screenshot and sends the target user to review after 3 reports.
func (s *Store) CreateReport(rep models.Report) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.db.Reports = append([]models.Report{rep}, s.db.Reports...)
	if target, ok := s.db.Users[rep.TargetUserID]; ok {
		target.Strikes++
		if target.Strikes >= 3 && !target.IsBanned {
			target.UnderReview = true
		}
		s.db.Users[rep.TargetUserID] = target
	}
	return s.saveLocked()
}

func (s *Store) ListAllReports() []models.Report {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]models.Report, len(s.db.Reports))
	copy(out, s.db.Reports)
	return out
}

func (s *Store) ListReportsByReporter(reporterID string) []models.Report {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]models.Report, 0)
	for _, r := range s.db.Reports {
		if r.ReporterID == reporterID {
			out = append(out, r)
		}
	}
	return out
}

func (s *Store) ListReportsAgainstUser(targetUserID string) []models.Report {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]models.Report, 0)
	for _, r := range s.db.Reports {
		if r.TargetUserID == targetUserID {
			out = append(out, r)
		}
	}
	return out
}

func containsID(list []string, target string) bool {
	for _, id := range list {
		if id == target {
			return true
		}
	}
	return false
}

func (s *Store) IsBlockedBetween(userA, userB string) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if a, ok := s.db.Users[userA]; ok && containsID(a.BlockedIDs, userB) {
		return true
	}
	if b, ok := s.db.Users[userB]; ok && containsID(b.BlockedIDs, userA) {
		return true
	}
	return false
}

func (s *Store) BlockUser(userID, targetID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	u, ok := s.db.Users[userID]
	if !ok {
		return errors.New("user not found")
	}
	if _, ok := s.db.Users[targetID]; !ok {
		return errors.New("target user not found")
	}
	if !containsID(u.BlockedIDs, targetID) {
		u.BlockedIDs = append(u.BlockedIDs, targetID)
		s.db.Users[userID] = u
		return s.saveLocked()
	}
	return nil
}

func (s *Store) UnblockUser(userID, targetID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	u, ok := s.db.Users[userID]
	if !ok {
		return errors.New("user not found")
	}
	next := make([]string, 0, len(u.BlockedIDs))
	for _, id := range u.BlockedIDs {
		if id != targetID {
			next = append(next, id)
		}
	}
	u.BlockedIDs = next
	s.db.Users[userID] = u
	return s.saveLocked()
}

func (s *Store) ListBlockedUsers(userID string) []models.PublicUser {
	s.mu.RLock()
	defer s.mu.RUnlock()
	u, ok := s.db.Users[userID]
	if !ok {
		return []models.PublicUser{}
	}
	out := make([]models.PublicUser, 0, len(u.BlockedIDs))
	for _, bid := range u.BlockedIDs {
		if target, exists := s.db.Users[bid]; exists {
			pub := target.Public()
			pub.IsBlocked = true
			out = append(out, pub)
		}
	}
	return out
}

func (s *Store) ListPostsForViewer(viewerID, authorID string) []models.Post {
	s.mu.RLock()
	defer s.mu.RUnlock()
	viewer, hasViewer := s.db.Users[viewerID]
	out := make([]models.Post, 0, len(s.db.Posts))
	for _, p := range s.db.Posts {
		if authorID != "" && p.AuthorID != authorID {
			continue
		}
		if hasViewer && containsID(viewer.BlockedIDs, p.AuthorID) {
			continue
		}
		if author, ok := s.db.Users[p.AuthorID]; ok && containsID(author.BlockedIDs, viewerID) {
			continue
		}
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].CreatedAt.After(out[j].CreatedAt)
	})
	return out
}

func (s *Store) DeleteUserAccount(userID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.db.Users[userID]; !ok {
		return errors.New("user not found")
	}
	delete(s.db.Users, userID)

	for id, other := range s.db.Users {
		if containsID(other.BlockedIDs, userID) {
			filtered := make([]string, 0, len(other.BlockedIDs))
			for _, bid := range other.BlockedIDs {
				if bid != userID {
					filtered = append(filtered, bid)
				}
			}
			other.BlockedIDs = filtered
			s.db.Users[id] = other
		}
	}

	nextPosts := make([]models.Post, 0, len(s.db.Posts))
	for _, p := range s.db.Posts {
		if p.AuthorID == userID {
			continue
		}
		likes := make([]string, 0, len(p.Likes))
		for _, lid := range p.Likes {
			if lid != userID {
				likes = append(likes, lid)
			}
		}
		p.Likes = likes
		replies := make([]models.Reply, 0, len(p.Replies))
		for _, r := range p.Replies {
			if r.AuthorID != userID {
				replies = append(replies, r)
			}
		}
		p.Replies = replies
		nextPosts = append(nextPosts, p)
	}
	s.db.Posts = nextPosts

	nextMsgs := make([]models.ChatMessage, 0, len(s.db.Messages))
	for _, m := range s.db.Messages {
		if m.FromID != userID && m.ToID != userID {
			nextMsgs = append(nextMsgs, m)
		}
	}
	s.db.Messages = nextMsgs

	return s.saveLocked()
}
