package auth

import (
	"path/filepath"
	"testing"

	"github.com/Cerothen/CMDdy/internal/database"
	"golang.org/x/crypto/bcrypt"
)

func newSvc(t *testing.T) (*AuthService, *database.DB) {
	t.Helper()
	db, err := database.New(filepath.Join(t.TempDir(), "cc.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	h, _ := bcrypt.GenerateFromPassword([]byte("rootpw"), 4)
	return New(db, "root", string(h)), db
}

func TestSessionTokenStoredHashed(t *testing.T) {
	s, db := newSvc(t)
	sess, err := s.Authenticate("root", "rootpw")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.GetSession(sess.ID); err == nil {
		t.Fatal("raw token found in the database; it should be stored hashed")
	}
	if _, err := db.GetSession(tokenKey(sess.ID)); err != nil {
		t.Fatal("hashed token missing:", err)
	}
	got, err := s.ValidateSession(sess.ID)
	if err != nil || got.ID != sess.ID || got.Role != "admin" {
		t.Fatalf("validate: %+v %v", got, err)
	}
	// A stolen database value is not a usable cookie.
	if _, err := s.ValidateSession(tokenKey(sess.ID)); err == nil {
		t.Fatal("the stored hash worked as a cookie")
	}
	_ = s.Logout(sess.ID)
	if _, err := s.ValidateSession(sess.ID); err == nil {
		t.Fatal("session survived logout")
	}
}

func TestSessionsFollowUserChanges(t *testing.T) {
	s, _ := newSvc(t)
	if err := s.CreateUser("ed", "pw-one-1234", "admin"); err != nil {
		t.Fatal(err)
	}
	a, err := s.Authenticate("ed", "pw-one-1234")
	if err != nil {
		t.Fatal(err)
	}
	// Demotion takes effect on the next request.
	if err := s.UpdateUser(a.UserID, "ed", "", "viewer"); err != nil {
		t.Fatal(err)
	}
	got, err := s.ValidateSession(a.ID)
	if err != nil || got.Role != "viewer" {
		t.Fatalf("after demotion: %+v %v", got, err)
	}
	// A password change signs the account out everywhere.
	b, _ := s.Authenticate("ed", "pw-one-1234")
	if err := s.UpdateUser(a.UserID, "ed", "pw-two-5678", "viewer"); err != nil {
		t.Fatal(err)
	}
	for _, tok := range []string{a.ID, b.ID} {
		if _, err := s.ValidateSession(tok); err == nil {
			t.Fatal("session survived a password change")
		}
	}
	// Deleting the user ends its sessions.
	c, err := s.Authenticate("ed", "pw-two-5678")
	if err != nil {
		t.Fatal(err)
	}
	name, err := s.DeleteUser(c.UserID)
	if err != nil || name != "ed" {
		t.Fatalf("delete: %q %v", name, err)
	}
	if _, err := s.ValidateSession(c.ID); err == nil {
		t.Fatal("session survived user deletion")
	}
	if err := s.UpdateUser(1, "root", "", "viewer"); err == nil {
		t.Fatal("rename onto the superuser name allowed")
	}
}

func TestUnknownUserRejected(t *testing.T) {
	s, _ := newSvc(t)
	if _, err := s.Authenticate("nobody", "x"); err == nil {
		t.Fatal("unknown user accepted")
	}
	if _, err := s.ValidateSession(""); err == nil {
		t.Fatal("empty token accepted")
	}
}
