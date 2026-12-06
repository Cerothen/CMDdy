package auth

import (
	"crypto/rand"
	"database/sql"
	"encoding/base32"
	"errors"
	"strings"
	"time"

	"github.com/Cerothen/CMDdy/internal/database"
	"github.com/Cerothen/CMDdy/internal/models"
)

// TokenPrefix starts every personal API token.
const TokenPrefix = "cmddy_pat_"

// NewAPIToken makes a token for the user and returns the secret (shown once).
func (s *AuthService) NewAPIToken(username, name string, scopes map[string]string, admin bool, expires *time.Time) (string, *database.APIToken, error) {
	b := make([]byte, 30)
	if _, err := rand.Read(b); err != nil {
		return "", nil, err
	}
	secret := TokenPrefix + strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(b))
	clean := map[string]string{}
	for _, f := range models.Features {
		if lv := scopes[f]; lv == "view" || lv == "edit" {
			clean[f] = lv
		}
	}
	t := &database.APIToken{Username: username, Name: name, Prefix: secret[:len(TokenPrefix)+6], Hash: tokenKey(secret),
		Scopes: clean, Admin: admin, ExpiresAt: expires, CreatedAt: time.Now()}
	if err := s.db.CreateAPIToken(t); err != nil {
		return "", nil, err
	}
	return secret, t, nil
}

// ValidateAPIToken turns a token into a session for its owner, limited to its scopes.
func (s *AuthService) ValidateAPIToken(secret, ip string) (*models.Session, error) {
	if !strings.HasPrefix(secret, TokenPrefix) {
		return nil, errors.New("invalid token")
	}
	t, err := s.db.APITokenByHash(tokenKey(secret))
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, errors.New("invalid token")
		}
		return nil, err
	}
	if t.ExpiresAt != nil && time.Now().After(*t.ExpiresAt) {
		return nil, errors.New("token expired")
	}
	sess := &models.Session{Username: t.Username, TokenID: t.ID, TokenName: t.Name, TokenScopes: t.Scopes, TokenAdmin: t.Admin}
	if s.superUser != "" && t.Username == s.superUser {
		sess.Role = "admin"
	} else {
		u, err := s.db.GetUserByUsername(t.Username)
		if err != nil {
			return nil, errors.New("invalid token")
		}
		sess.UserID, sess.Role = u.ID, u.Role
	}
	s.db.TouchAPIToken(t.ID, ip)
	return sess, nil
}
