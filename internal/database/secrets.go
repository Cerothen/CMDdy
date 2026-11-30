package database

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// Secrets at rest.
//
// DNS provider credentials and the settings blobs that hold client secrets, tokens
// and passwords (SSO, caddy-security, notifications, tunnels, stats API) are stored
// AES-256-GCM encrypted with a random key kept in "secret.key" next to the database
// (mode 0600). This keeps those values out of database copies, backups and
// snapshots that are taken without the key file. It does not protect against
// someone who can read the whole data directory: the key lives there too.
//
// Values written before encryption existed are plain text; they are still read and
// are encrypted the next time they are saved.

const sealedPrefix = "enc:v1:"

// keyFileName is the key file, in the database's directory.
const keyFileName = "secret.key"

func loadOrCreateKey(dbPath string) ([]byte, error) {
	path := filepath.Join(filepath.Dir(dbPath), keyFileName)
	if b, err := os.ReadFile(path); err == nil {
		key, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(b)))
		if err != nil || len(key) != 32 {
			return nil, fmt.Errorf("%s is not a valid key", path)
		}
		return key, nil
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		if os.IsExist(err) { // another process won the race
			return loadOrCreateKey(dbPath)
		}
		return nil, err
	}
	_, werr := f.WriteString(base64.StdEncoding.EncodeToString(key) + "\n")
	cerr := f.Close()
	if werr != nil || cerr != nil {
		_ = os.Remove(path)
		return nil, errors.Join(werr, cerr)
	}
	return key, nil
}

func (db *DB) aead() (cipher.AEAD, error) {
	if db.key == nil {
		return nil, errors.New("no secret key loaded")
	}
	block, err := aes.NewCipher(db.key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// seal encrypts s. Empty strings stay empty so "not set" checks keep working.
func (db *DB) seal(s string) (string, error) {
	if s == "" || strings.HasPrefix(s, sealedPrefix) {
		return s, nil
	}
	g, err := db.aead()
	if err != nil {
		return "", err
	}
	nonce := make([]byte, g.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	out := g.Seal(nonce, nonce, []byte(s), nil)
	return sealedPrefix + base64.StdEncoding.EncodeToString(out), nil
}

// open decrypts a sealed value; plain-text (legacy) values pass through unchanged.
func (db *DB) open(s string) (string, error) {
	if !strings.HasPrefix(s, sealedPrefix) {
		return s, nil
	}
	raw, err := base64.StdEncoding.DecodeString(s[len(sealedPrefix):])
	if err != nil {
		return "", fmt.Errorf("sealed value: %w", err)
	}
	g, err := db.aead()
	if err != nil {
		return "", err
	}
	if len(raw) < g.NonceSize() {
		return "", errors.New("sealed value too short")
	}
	pt, err := g.Open(nil, raw[:g.NonceSize()], raw[g.NonceSize():], nil)
	if err != nil {
		return "", fmt.Errorf("cannot decrypt a stored secret (was %s replaced?): %w", keyFileName, err)
	}
	return string(pt), nil
}

// sealJSON marshals v and encrypts it.
func (db *DB) sealJSON(v interface{}) (string, error) {
	return db.seal(marshalJSON(v))
}

// KeyPath is the file holding the key for secrets at rest. Backups must include it.
func (db *DB) KeyPath() string { return filepath.Join(filepath.Dir(db.path), keyFileName) }
