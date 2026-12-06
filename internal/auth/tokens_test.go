package auth

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/Cerothen/CMDdy/internal/database"
	"github.com/Cerothen/CMDdy/internal/models"
)

func TestAPITokens(t *testing.T) {
	db, err := database.New(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	a := New(db, "root", "")
	if _, err := db.CreateUser("ed", "x", "editor"); err != nil {
		t.Fatal(err)
	}
	secret, tok, err := a.NewAPIToken("ed", "ci", map[string]string{"hosts": "edit", "settings": "view", "bogus": "edit", "logs": "admin"}, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(tok.Scopes) != 2 {
		t.Fatalf("scopes %v", tok.Scopes)
	}
	s, err := a.ValidateAPIToken(secret, "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	if s.Role != "editor" || !s.Token() {
		t.Fatalf("session %+v", s)
	}
	if !a.Can(s, "hosts", "edit") || a.Can(s, "settings", "edit") || !a.Can(s, "settings", "view") || a.Can(s, "audit", "view") {
		t.Fatal("scopes not applied")
	}
	if a.HasFlag(s, models.FlagUnban) {
		t.Fatal("token without threats:edit got the unban flag")
	}
	if _, err := a.ValidateAPIToken(secret+"x", ""); err == nil {
		t.Fatal("wrong secret accepted")
	}
	past := time.Now().Add(-time.Hour)
	old, _, _ := a.NewAPIToken("ed", "old", map[string]string{"hosts": "view"}, false, &past)
	if _, err := a.ValidateAPIToken(old, ""); err == nil {
		t.Fatal("expired token accepted")
	}
	// Superuser tokens act as admin but stay within scopes.
	rs, _, _ := a.NewAPIToken("root", "r", map[string]string{"dashboard": "view"}, true, nil)
	s, err = a.ValidateAPIToken(rs, "")
	if err != nil || s.Role != "admin" || !s.TokenAdmin || a.Can(s, "hosts", "view") {
		t.Fatalf("root token %+v %v", s, err)
	}
	// Deleting the user removes its tokens.
	u, _ := db.GetUserByUsername("ed")
	if _, err := a.DeleteUser(u.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := a.ValidateAPIToken(secret, ""); err == nil {
		t.Fatal("token of a deleted user accepted")
	}
}
