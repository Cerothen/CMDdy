// Package portagent is shared by CMDdy and cmddy-port-agent: the WireGuard keys and
// userspace interface (wireguard-go on a gVisor netstack, so no TUN device or root is
// needed), the WebSocket connection, the control messages and the public port forwarders of the agent.
package portagent

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"

	"golang.org/x/crypto/curve25519"
	"golang.org/x/crypto/ssh"
)

// GenerateWGKey returns a new WireGuard private key and its public key (base64).
func GenerateWGKey() (priv, pub string, err error) {
	k := make([]byte, 32)
	if _, err = rand.Read(k); err != nil {
		return "", "", err
	}
	k[0] &= 248
	k[31] = (k[31] & 127) | 64
	priv = base64.StdEncoding.EncodeToString(k)
	pub, err = WGPublicKey(priv)
	return priv, pub, err
}

// WGPublicKey derives the public key of a base64 private key.
func WGPublicKey(priv string) (string, error) {
	k, err := decodeKey(priv)
	if err != nil {
		return "", err
	}
	p, err := curve25519.X25519(k, curve25519.Basepoint)
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(p), nil
}

func decodeKey(b64 string) ([]byte, error) {
	k, err := base64.StdEncoding.DecodeString(b64)
	if err != nil || len(k) != 32 {
		return nil, errors.New("invalid WireGuard key")
	}
	return k, nil
}

// hexKey converts a base64 key to the hex form wireguard-go's configuration uses.
func hexKey(b64 string) (string, error) {
	k, err := decodeKey(b64)
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(k), nil
}

// GenerateSSHKey returns a new ed25519 private key (OpenSSH PEM) and its authorized_keys line.
func GenerateSSHKey(comment string) (privPEM, authorized string, err error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", "", err
	}
	blk, err := ssh.MarshalPrivateKey(priv, comment)
	if err != nil {
		return "", "", err
	}
	sp, err := ssh.NewPublicKey(pub)
	if err != nil {
		return "", "", err
	}
	return string(pem.EncodeToMemory(blk)), string(ssh.MarshalAuthorizedKey(sp)), nil
}

// SSHPublicKey returns the authorized_keys line of a PEM private key.
func SSHPublicKey(privPEM string) (string, error) {
	s, err := ssh.ParsePrivateKey([]byte(privPEM))
	if err != nil {
		return "", err
	}
	return string(ssh.MarshalAuthorizedKey(s.PublicKey())), nil
}

// Fingerprint is the short form of a public key or tunnel ID for display.
func Fingerprint(pub string) string {
	if len(pub) < 12 {
		return pub
	}
	return pub[:12]
}
