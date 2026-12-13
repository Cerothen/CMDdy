package models

import (
	"fmt"
	"time"
)

// Client certificates: CMDdy runs its own certificate authority (CA) and issues
// certificates that browsers and devices present to reach hosts that require them.

// ClientCA is a CMDdy client certificate authority. Its private key stays sealed in the
// database and never leaves it. Only the active CA is trusted by Caddy.
type ClientCA struct {
	ID          int64     `json:"id"`
	Name        string    `json:"name"`
	CertPEM     string    `json:"cert_pem"`
	Fingerprint string    `json:"fingerprint"`
	NotBefore   time.Time `json:"not_before"`
	NotAfter    time.Time `json:"not_after"`
	Active      bool      `json:"active"`
	CreatedAt   time.Time `json:"created_at"`
}

// ClientCert is a certificate issued by a CMDdy CA. Its private key is never stored.
type ClientCert struct {
	ID           int64      `json:"id"`
	CAID         int64      `json:"ca_id"`
	Serial       string     `json:"serial"` // decimal, as Caddy's {http.request.tls.client.serial}
	CommonName   string     `json:"common_name"`
	UserID       *int64     `json:"user_id"`      // linked CMDdy user (nil: none, or the config.yaml admin)
	ConfigAdmin  bool       `json:"config_admin"` // linked to the config.yaml admin (user id 0)
	Username     string     `json:"username"`     // the linked user's name (read only)
	Fingerprint  string     `json:"fingerprint"`  // SHA-256 of the certificate, hex
	CertPEM      string     `json:"cert_pem,omitempty"`
	NotBefore    time.Time  `json:"not_before"`
	NotAfter     time.Time  `json:"not_after"`
	RevokedAt    *time.Time `json:"revoked_at"`
	RevokeReason string     `json:"revoke_reason"`
	CreatedBy    string     `json:"created_by"`
	CreatedAt    time.Time  `json:"created_at"`
	Status       string     `json:"status"` // valid, revoked, expired, untrusted (read only)
}

// Linked reports whether the certificate belongs to a CMDdy user.
func (c *ClientCert) Linked() bool { return c.ConfigAdmin || c.UserID != nil }

// OwnerID is the linked user's id (0 for the config.yaml admin), or -1 when none.
func (c *ClientCert) OwnerID() int64 {
	switch {
	case c.ConfigAdmin:
		return 0
	case c.UserID != nil:
		return *c.UserID
	}
	return -1
}

// ClientCertStatus says whether a certificate is usable now.
func ClientCertStatus(c *ClientCert, activeCA int64, now time.Time) string {
	switch {
	case c.RevokedAt != nil:
		return "revoked"
	case now.After(c.NotAfter):
		return "expired"
	case c.CAID != activeCA:
		return "untrusted"
	}
	return "valid"
}

// ClientUserURI is the URI SAN that ties a certificate to a CMDdy user; hosts that only
// allow some users match it ({http.request.tls.client.san.uris.0}).
func ClientUserURI(userID int64) string { return fmt.Sprintf("urn:cmddy:user:%d", userID) }

// Client certificate modes of a host.
const (
	ClientAuthAny    = "any"    // any valid certificate from the CMDdy CA
	ClientAuthPicked = "picked" // only the picked users, groups and certificates
)

// HostClientAuth is a host's client certificate requirement.
type HostClientAuth struct {
	Mode   string  `json:"mode"`   // "" (off), any, picked
	Users  []int64 `json:"users"`  // user ids; 0 is the config.yaml admin
	Groups []int64 `json:"groups"` // user group ids
	Certs  []int64 `json:"certs"`  // client certificate ids
	// Names travel in exported host files instead of the instance's own ids.
	UserNames   []string `json:"user_names,omitempty"`
	GroupNames  []string `json:"group_names,omitempty"`
	CertSerials []string `json:"cert_serials,omitempty"`
}

// ClientCertSettings are the global client certificate settings.
type ClientCertSettings struct {
	Enabled bool `json:"enabled"`
	Days    int  `json:"days"` // default lifetime of new certificates
}

// Normalized clamps the settings to sane values.
func (s ClientCertSettings) Normalized() ClientCertSettings {
	if s.Days < 1 || s.Days > 3650 {
		s.Days = 365
	}
	return s
}

// Normalize checks the mode and tidies the lists. Layer 4 hosts can't require client
// certificates (Caddy checks them in the HTTP server's TLS handshake).
func (a *HostClientAuth) Normalize(hostType string) error {
	if a == nil {
		return nil
	}
	switch a.Mode {
	case "", ClientAuthAny, ClientAuthPicked:
	default:
		return fmt.Errorf("client certificate mode must be empty, %q or %q", ClientAuthAny, ClientAuthPicked)
	}
	if hostType == "l4" {
		a.Mode = ""
	}
	if a.Mode != ClientAuthPicked {
		a.Users, a.Groups, a.Certs = []int64{}, []int64{}, []int64{}
	}
	a.Users, a.Groups, a.Certs = uniqueIDs(a.Users, true), uniqueIDs(a.Groups, false), uniqueIDs(a.Certs, false)
	a.UserNames, a.GroupNames, a.CertSerials = nil, nil, nil
	return nil
}

func uniqueIDs(in []int64, zeroOK bool) []int64 {
	out := []int64{}
	seen := map[int64]bool{}
	for _, v := range in {
		if v < 0 || (v == 0 && !zeroOK) || seen[v] {
			continue
		}
		seen[v] = true
		out = append(out, v)
	}
	return out
}
