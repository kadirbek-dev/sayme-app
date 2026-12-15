package store

import (
	"path/filepath"
	"testing"
	"time"

	"sayme/internal/models"
)

func TestStoreStartsCleanAndHandlesThreeStrikes(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "db.json")
	st, err := New(dbPath)
	if err != nil {
		t.Fatalf("New store failed: %v", err)
	}

	if users := st.ListUsers(""); len(users) != 0 {
		t.Fatalf("expected clean initial DB with 0 users, got %d", len(users))
	}
	if posts := st.ListPosts(""); len(posts) != 0 {
		t.Fatalf("expected clean initial DB with 0 posts, got %d", len(posts))
	}

	// Register two users
	target := models.User{
		ID:        "usr_target",
		Email:     "target@example.com",
		Username:  "TargetUser",
		Role:      "user",
		CreatedAt: time.Now(),
	}
	reporter := models.User{
		ID:        "usr_reporter",
		Email:     "reporter@example.com",
		Username:  "ReporterUser",
		Role:      "user",
		CreatedAt: time.Now(),
	}
	if err := st.CreateUser(target); err != nil {
		t.Fatalf("CreateUser target failed: %v", err)
	}
	if err := st.CreateUser(reporter); err != nil {
		t.Fatalf("CreateUser reporter failed: %v", err)
	}

	// File 3 reports -> target should automatically move to UnderReview
	for i := 1; i <= 3; i++ {
		rep := models.Report{
			ID:               "rep_" + string(rune('0'+i)),
			ReporterID:       reporter.ID,
			ReporterUsername: reporter.Username,
			TargetUserID:     target.ID,
			TargetUsername:   target.Username,
			Reason:           "spam",
			Details:          "test report",
			ScreenshotURL:    "/uploads/proof.png",
			Status:           "pending",
			CreatedAt:        time.Now(),
		}
		if err := st.CreateReport(rep); err != nil {
			t.Fatalf("CreateReport %d failed: %v", i, err)
		}
	}

	updated, ok := st.GetUserByID(target.ID)
	if !ok {
		t.Fatal("target user not found")
	}
	if updated.Strikes != 3 {
		t.Fatalf("expected 3 strikes, got %d", updated.Strikes)
	}
	if !updated.UnderReview {
		t.Fatal("expected UnderReview=true after 3 reports")
	}

	// Admin clears review
	cleared, err := st.ClearReview(target.ID)
	if err != nil {
		t.Fatalf("ClearReview failed: %v", err)
	}
	if cleared.UnderReview {
		t.Fatal("expected UnderReview=false after ClearReview")
	}
}

func TestEmailCodeLifecycleAndEncryptedChat(t *testing.T) {
	st, err := New(filepath.Join(t.TempDir(), "db.json"))
	if err != nil {
		t.Fatalf("New store failed: %v", err)
	}

	if err := st.SaveEmailCode("test@example.com", "123456", time.Minute); err != nil {
		t.Fatalf("SaveEmailCode failed: %v", err)
	}
	if st.VerifyEmailCode("test@example.com", "000000") {
		t.Fatal("expected wrong code to fail")
	}
	if !st.VerifyEmailCode("test@example.com", "123456") {
		t.Fatal("expected valid code to succeed")
	}
	if st.VerifyEmailCode("test@example.com", "123456") {
		t.Fatal("expected consumed code to fail on reuse")
	}

	msg := models.ChatMessage{
		ID:        "msg_1",
		FromID:    "usr_a",
		ToID:      "usr_b",
		Cipher:    "base64ciphertext==",
		IV:        "base64iv==",
		CreatedAt: time.Now(),
	}
	if err := st.AddMessage(msg); err != nil {
		t.Fatalf("AddMessage failed: %v", err)
	}
	msgs := st.ListMessages("usr_a", "usr_b")
	if len(msgs) != 1 || msgs[0].Cipher != "base64ciphertext==" {
		t.Fatalf("unexpected chat messages: %+v", msgs)
	}
}
