package config

import (
	"errors"
	"fmt"
	"os"

	"go.yaml.in/yaml/v3"
	"golang.org/x/crypto/bcrypt"
)

// ReadSignIn returns the superuser's name and password hash in a config.yaml.
func ReadSignIn(data []byte) (username, hash string, err error) {
	var c Config
	if err := yaml.Unmarshal(data, &c); err != nil {
		return "", "", err
	}
	if c.Username == "" || c.PasswordHash == "" {
		return "", "", errors.New("it has no superuser sign-in")
	}
	if _, err := bcrypt.Cost([]byte(c.PasswordHash)); err != nil {
		return "", "", fmt.Errorf("password_hash: %w", err)
	}
	return c.Username, c.PasswordHash, nil
}

// Writable reports whether CMDdy may change the config file (packages keep it read-only).
func Writable(path string) bool {
	if path == "" {
		return false
	}
	f, err := os.OpenFile(path, os.O_WRONLY, 0)
	if err != nil {
		return false
	}
	return f.Close() == nil
}

// WriteSignIn changes the superuser's name and password hash in the config file at path.
// Its other settings and comments stay. CMDdy reads it when it starts.
func WriteSignIn(path, username, hash string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var doc yaml.Node
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return err
	}
	if len(doc.Content) == 0 || doc.Content[0].Kind != yaml.MappingNode {
		return fmt.Errorf("%s has no settings", path)
	}
	m := doc.Content[0]
	for _, kv := range [][2]string{{"username", username}, {"password_hash", hash}} {
		val := &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Style: yaml.DoubleQuotedStyle, Value: kv[1]}
		found := false
		for i := 0; i+1 < len(m.Content); i += 2 {
			if m.Content[i].Value == kv[0] {
				val.LineComment = m.Content[i+1].LineComment
				m.Content[i+1], found = val, true
			}
		}
		if !found {
			m.Content = append(m.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: kv[0]}, val)
		}
	}
	out, err := yaml.Marshal(&doc)
	if err != nil {
		return err
	}
	return os.WriteFile(path, out, 0o600) // keeps the mode of the existing file
}
