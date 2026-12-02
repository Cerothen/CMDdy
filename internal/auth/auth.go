package auth

import (
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"strings"
	"time"

	"github.com/Cerothen/CMDdy/internal/database"
	"github.com/Cerothen/CMDdy/internal/models"
	"golang.org/x/crypto/bcrypt"
)

type AuthService struct {
	db            *database.DB
	superUser     string
	superPassHash string
}

func New(db *database.DB, superUser, superPassHash string) *AuthService {
	return &AuthService{db: db, superUser: superUser, superPassHash: superPassHash}
}

// tokenKey is what the database stores for a session token: its SHA-256, so a
// copy of the database (a backup, a stolen file) holds no usable sign-ins.
func tokenKey(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// dummyHash is compared against when the username is unknown, so a failed
// sign-in takes the same time whether or not the account exists.
var dummyHash, _ = bcrypt.GenerateFromPassword([]byte("cmddy-no-such-user"), 12)

// Authenticate checks the provided credentials against the superuser first,
// then against database users. On success it creates and returns a new session.
func (s *AuthService) Authenticate(username, password string) (*models.Session, error) {
	var userID int64
	var role string

	if s.superUser != "" && username == s.superUser {
		if err := bcrypt.CompareHashAndPassword([]byte(s.superPassHash), []byte(password)); err != nil {
			return nil, errors.New("invalid credentials")
		}
		userID = 0
		role = "admin"
	} else {
		user, err := s.db.GetUserByUsername(username)
		if err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				_ = bcrypt.CompareHashAndPassword(dummyHash, []byte(password))
				return nil, errors.New("invalid credentials")
			}
			return nil, err
		}
		if err := bcrypt.CompareHashAndPassword([]byte(user.PasswordHash), []byte(password)); err != nil {
			return nil, errors.New("invalid credentials")
		}
		userID = user.ID
		role = user.Role
	}

	return s.NewSession(userID, username, role)
}

// CheckPassword reports whether password is username's password (superuser or database
// user), without signing in.
func (s *AuthService) CheckPassword(username, password string) bool {
	if s.superUser != "" && username == s.superUser {
		return bcrypt.CompareHashAndPassword([]byte(s.superPassHash), []byte(password)) == nil
	}
	user, err := s.db.GetUserByUsername(username)
	if err != nil {
		_ = bcrypt.CompareHashAndPassword(dummyHash, []byte(password))
		return false
	}
	return bcrypt.CompareHashAndPassword([]byte(user.PasswordHash), []byte(password)) == nil
}

// NewSession signs a user in (password, single sign-on or passkey) and returns the session.
func (s *AuthService) NewSession(userID int64, username, role string) (*models.Session, error) {
	tokenBytes := make([]byte, 32)
	if _, err := rand.Read(tokenBytes); err != nil {
		return nil, err
	}
	sessionID := hex.EncodeToString(tokenBytes)

	session := &models.Session{
		ID:        sessionID,
		UserID:    userID,
		Username:  username,
		Role:      role,
		ExpiresAt: time.Now().Add(24 * time.Hour),
	}

	stored := *session
	stored.ID = tokenKey(sessionID)
	if err := s.db.CreateSession(&stored); err != nil {
		return nil, err
	}

	return session, nil
}

// SuperUser is the config.yaml superuser name ("" when none).
func (s *AuthService) SuperUser() string { return s.superUser }

// ValidateSession looks up the session by ID and verifies it has not expired.
// The role and username come from the user's current record, not from the
// moment of sign-in, so a demotion takes effect on the next request and a
// deleted account's sign-ins stop working at once.
func (s *AuthService) ValidateSession(sessionID string) (*models.Session, error) {
	if sessionID == "" {
		return nil, errors.New("invalid session")
	}
	key := tokenKey(sessionID)
	session, err := s.db.GetSession(key)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, errors.New("invalid session")
		}
		return nil, err
	}
	if time.Now().After(session.ExpiresAt) {
		_ = s.db.DeleteSession(key)
		return nil, errors.New("session expired")
	}
	if session.UserID == 0 {
		if s.superUser == "" || session.Username != s.superUser {
			_ = s.db.DeleteSession(key)
			return nil, errors.New("invalid session")
		}
	} else {
		u, err := s.db.GetUserByID(session.UserID)
		if err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				_ = s.db.DeleteSession(key)
				return nil, errors.New("invalid session")
			}
			return nil, err
		}
		session.Username = u.Username
		session.Role = u.Role
	}
	session.ID = sessionID
	return session, nil
}

// Logout deletes the session from the database.
func (s *AuthService) Logout(sessionID string) error {
	return s.db.DeleteSession(tokenKey(sessionID))
}

// CreateUser hashes the password with bcrypt cost 12 and stores the user and optional tag permissions.
func (s *AuthService) CreateUser(username, password, role string, perms ...[]models.UserPermission) error {
	if username == "" || password == "" {
		return errors.New("username and password are required")
	}
	if role == "" {
		role = "viewer"
	}
	if role != "admin" && role != "editor" && role != "viewer" {
		return errors.New("invalid role: must be admin, editor, or viewer")
	}
	if s.superUser != "" && username == s.superUser {
		return errors.New("username reserved by superuser")
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(password), 12)
	if err != nil {
		return err
	}
	id, err := s.db.CreateUser(username, string(hash), role)
	if err != nil {
		return err
	}
	if len(perms) > 0 && len(perms[0]) > 0 {
		return s.db.SetUserPermissions(id, perms[0])
	}
	return nil
}

// UpdateUser updates an existing user and optionally replaces tag permissions.
func (s *AuthService) UpdateUser(id int64, username, password, role string, perms ...[]models.UserPermission) error {
	if role != "" && role != "admin" && role != "editor" && role != "viewer" {
		return errors.New("invalid role: must be admin, editor, or viewer")
	}
	var passwordHash string
	if password != "" {
		hash, err := bcrypt.GenerateFromPassword([]byte(password), 12)
		if err != nil {
			return err
		}
		passwordHash = string(hash)
	}
	if _, err := s.db.GetUserByID(id); err != nil {
		return err
	}
	if s.superUser != "" && username == s.superUser {
		return errors.New("username reserved by superuser")
	}
	if err := s.db.UpdateUser(id, username, passwordHash, role); err != nil {
		return err
	}
	// A new password signs the account out everywhere.
	if passwordHash != "" {
		_ = s.db.DeleteUserSessions(id)
	}
	// The user's two-factor secret, passkeys, API tokens and sign-ins follow the
	// rename in the database (see database/schema.go).
	if len(perms) > 0 && perms[0] != nil {
		return s.db.SetUserPermissions(id, perms[0])
	}
	return nil
}

// DeleteUser removes a user by ID.
// Its sign-ins and two-factor secret go with it.
func (s *AuthService) DeleteUser(id int64) (string, error) {
	u, err := s.db.GetUserByID(id)
	if err != nil {
		return "", err
	}
	if err := s.db.DeleteUser(id); err != nil {
		return "", err
	}
	_ = s.db.DeleteUserSessions(id)
	_ = s.db.DeleteUserTOTP(u.Username)
	_ = s.db.DeleteUserAPITokens(u.Username)
	_ = s.db.DeleteUserPasskeys(u.Username)
	return u.Username, nil
}

// ListUsers returns all users from the database, plus the YAML superuser if configured.
func (s *AuthService) ListUsers() ([]models.User, error) {
	users, err := s.db.ListUsers()
	if err != nil {
		return nil, err
	}
	if s.superUser != "" {
		super := models.User{
			ID:       0,
			Username: s.superUser,
			Role:     "admin",
			IsSuper:  true,
		}
		users = append([]models.User{super}, users...)
	}
	return users, nil
}

// GetUserPermissions returns the security-tag permissions for a session.
func (s *AuthService) GetUserPermissions(sess *models.Session) []models.UserPermission {
	if sess == nil || sess.Role == "admin" || sess.UserID == 0 {
		return nil
	}
	perms, _ := s.db.GetUserPermissions(sess.UserID)
	// Tag permissions from the user's groups count as the user's own.
	e := s.Effective(sess)
	groupTags := e.Tags[:len(e.Tags)-len(perms)] // Effective lists group grants first, then the user's own
	for _, g := range groupTags {
		perms = append(perms, models.UserPermission{UserID: sess.UserID, Tag: g.Tag, Permission: g.Permission, Sections: g.Sections})
	}
	return perms
}

// CanViewHost checks whether the session user can view a host with the given security tag.
// Admins can view all hosts. Non-admins require a "view" or "edit" permission matching
// the host's security_tag (or "*" wildcard; empty tag uses "untagged" or role fallback if no tag restrictions exist).
func (s *AuthService) CanViewHost(sess *models.Session, securityTag string) bool {
	if sess == nil {
		return false
	}
	if sess.Role == "admin" {
		return true
	}
	if !s.Can(sess, "hosts", "view") {
		return false
	}
	perms := s.GetUserPermissions(sess)
	tags := models.SplitTags(securityTag)
	if len(tags) == 0 {
		// If untagged: allow if user has "*", "untagged", or no explicit tag restrictions
		for _, p := range perms {
			if p.Tag == "*" || strings.EqualFold(p.Tag, "untagged") {
				return true
			}
		}
		return len(perms) == 0
	}
	// A host with several tags is visible when any of its tags is granted.
	for _, tag := range tags {
		for _, p := range perms {
			if p.Tag == "*" || strings.EqualFold(p.Tag, tag) {
				if p.Permission == "view" || p.Permission == "edit" {
					return true
				}
				break
			}
		}
	}
	return false
}

// CanEditHost checks whether the session user can edit a host with the given security tag.
// Admins can edit all hosts. Non-admins require an "edit" permission matching the host's
// security_tag (or "*" wildcard) — even viewers granted "edit" on a specific tag, or editors
// with matching tag permission.
func (s *AuthService) CanEditHost(sess *models.Session, securityTag string) bool {
	if sess == nil {
		return false
	}
	if sess.Role == "admin" {
		return true
	}
	if !s.Can(sess, "hosts", "edit") {
		return false
	}
	perms := s.GetUserPermissions(sess)
	tags := models.SplitTags(securityTag)
	if len(tags) == 0 {
		for _, p := range perms {
			if (p.Tag == "*" || strings.EqualFold(p.Tag, "untagged")) && p.Permission == "edit" {
				return true
			}
		}
		return len(perms) == 0 && sess.Role == "editor"
	}
	// A host with several tags is editable when edit is granted on any of its tags.
	for _, tag := range tags {
		for _, p := range perms {
			if (p.Tag == "*" || strings.EqualFold(p.Tag, tag)) && p.Permission == "edit" {
				return true
			}
		}
	}
	return false
}
