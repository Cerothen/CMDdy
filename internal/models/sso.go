package models

import (
	"regexp"
	"strings"
)

// SSOSettings configures sign-in to CMDdy itself through OpenID Connect or SAML.
type SSOSettings struct {
	// PublicURL is how browsers reach CMDdy (https://cmddy.example.com); empty = taken
	// from each request. The identity provider must send users back to this address.
	PublicURL string        `json:"public_url"`
	Providers []SSOProvider `json:"providers"`
	// HidePasswordLogin hides the password form on the sign-in page (it still works
	// at /#password, so the config.yaml superuser can always get in).
	HidePasswordLogin bool `json:"hide_password_login"`
}

// SSOProvider is one identity provider.
type SSOProvider struct {
	ID      string `json:"id"`   // short slug used in URLs
	Type    string `json:"type"` // oidc | saml
	Name    string `json:"name"` // button label
	Enabled bool   `json:"enabled"`

	// OpenID Connect
	Issuer       string `json:"issuer,omitempty"`
	ClientID     string `json:"client_id,omitempty"`
	ClientSecret string `json:"client_secret,omitempty"`
	Scopes       string `json:"scopes,omitempty"` // extra scopes besides "openid"

	// SAML 2.0
	IDPMetadataURL string `json:"idp_metadata_url,omitempty"`
	IDPMetadataXML string `json:"idp_metadata_xml,omitempty"`

	// Claim / attribute names (empty = sensible defaults).
	UsernameClaim string `json:"username_claim,omitempty"`
	GroupsClaim   string `json:"groups_claim,omitempty"`

	// Account handling.
	AutoCreate    bool             `json:"auto_create"`    // create a CMDdy user on first sign-in
	DefaultRole   string           `json:"default_role"`   // viewer | editor | admin, for new users
	AllowedGroups string           `json:"allowed_groups"` // one per line; empty = everyone the IdP lets through
	RoleMappings  []SSORoleMapping `json:"role_mappings"`  // first match wins; sets the role on every sign-in
}

// SSORoleMapping gives members of an IdP group a CMDdy role.
type SSORoleMapping struct {
	Group string `json:"group"`
	Role  string `json:"role"`
}

var ssoIDRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`)

// ValidSSOID reports whether id is a usable provider slug.
func ValidSSOID(id string) bool { return ssoIDRe.MatchString(id) }

// Normalized fills defaults and trims fields.
func (s SSOSettings) Normalized() SSOSettings {
	s.PublicURL = strings.TrimRight(strings.TrimSpace(s.PublicURL), "/")
	out := make([]SSOProvider, 0, len(s.Providers))
	for _, p := range s.Providers {
		p.ID = strings.ToLower(strings.TrimSpace(p.ID))
		p.Type = strings.ToLower(strings.TrimSpace(p.Type))
		p.Name = strings.TrimSpace(p.Name)
		p.Issuer = strings.TrimRight(strings.TrimSpace(p.Issuer), "/")
		p.ClientID = strings.TrimSpace(p.ClientID)
		p.IDPMetadataURL = strings.TrimSpace(p.IDPMetadataURL)
		p.UsernameClaim = strings.TrimSpace(p.UsernameClaim)
		p.GroupsClaim = strings.TrimSpace(p.GroupsClaim)
		switch p.DefaultRole {
		case "admin", "editor", "viewer":
		default:
			p.DefaultRole = "viewer"
		}
		if p.Name == "" {
			p.Name = p.ID
		}
		maps := p.RoleMappings[:0:0]
		for _, m := range p.RoleMappings {
			m.Group = strings.TrimSpace(m.Group)
			if m.Group != "" && (m.Role == "admin" || m.Role == "editor" || m.Role == "viewer") {
				maps = append(maps, m)
			}
		}
		p.RoleMappings = maps
		out = append(out, p)
	}
	s.Providers = out
	return s
}

// Provider finds a provider by id.
func (s SSOSettings) Provider(id string) *SSOProvider {
	for i := range s.Providers {
		if s.Providers[i].ID == id {
			return &s.Providers[i]
		}
	}
	return nil
}
