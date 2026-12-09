package models

import (
	"strings"
	"time"
)

// ---------- IP access lists ----------

// AccessRule is one line of an access list. Rules are checked top to bottom and the
// first one that matches the client decides.
type AccessRule struct {
	Action  string `json:"action"` // allow or deny
	Type    string `json:"type"`   // ip, file, url, lan, host, any
	Value   string `json:"value"`  // IPs/CIDRs (ip), list file paths (file), list URLs (url), hostnames (host)
	Comment string `json:"comment"`
	// RefreshHours is how often url lists are downloaded again (0 = every 24 hours).
	RefreshHours int `json:"refresh_hours,omitempty"`
}

// AccessList is a reusable, ordered set of allow/deny rules linked to hosts.
type AccessList struct {
	ID          int64        `json:"id"`
	Name        string       `json:"name"`
	Description string       `json:"description"`
	Rules       []AccessRule `json:"rules"`
	// DefaultAction applies when no rule matches: allow or deny.
	DefaultAction string `json:"default_action"`
	// DenyAction is what a denied client gets: 403, 404 or abort (close the connection).
	DenyAction string `json:"deny_action"`
	// UseClientIP matches the client IP Caddy derives from trusted proxies (client_ip)
	// instead of the connecting address (remote_ip).
	UseClientIP bool      `json:"use_client_ip"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
	HostCount   int       `json:"host_count"`
}

// Normalize tidies an access list in place.
func (a *AccessList) Normalize() {
	a.Name = strings.TrimSpace(a.Name)
	if a.DefaultAction != "deny" {
		a.DefaultAction = "allow"
	}
	switch a.DenyAction {
	case "404", "abort":
	default:
		a.DenyAction = "403"
	}
	var rules []AccessRule
	for _, r := range a.Rules {
		r.Action = strings.ToLower(strings.TrimSpace(r.Action))
		if r.Action != "deny" {
			r.Action = "allow"
		}
		r.Type = strings.ToLower(strings.TrimSpace(r.Type))
		switch r.Type {
		case "ip", "file", "url", "lan", "host", "any":
		default:
			r.Type = "ip"
		}
		var vals []string
		for _, v := range strings.FieldsFunc(r.Value, func(c rune) bool { return c == '\n' || c == ',' || c == '\r' || (c == ' ' && r.Type != "file") }) {
			if v = strings.TrimSpace(v); v != "" {
				vals = append(vals, v)
			}
		}
		r.Value = strings.Join(vals, "\n")
		r.Comment = strings.TrimSpace(r.Comment)
		if r.Type != "url" {
			r.RefreshHours = 0
		} else if r.RefreshHours < 0 {
			r.RefreshHours = 0
		} else if r.RefreshHours > 24*30 {
			r.RefreshHours = 24 * 30
		}
		if r.Value == "" && (r.Type == "ip" || r.Type == "file" || r.Type == "url" || r.Type == "host") {
			continue
		}
		rules = append(rules, r)
	}
	if rules == nil {
		rules = []AccessRule{}
	}
	a.Rules = rules
}

// ---------- rate limiting (github.com/mholt/caddy-ratelimit) ----------

// RateLimitZone is one rate limit: at most Events requests per Window for each key.
type RateLimitZone struct {
	Name      string `json:"name"`
	Key       string `json:"key"` // ip, client_ip, host, path, header:<Name>, or a raw placeholder
	Events    int    `json:"events"`
	WindowSec int    `json:"window_sec"`
	Paths     string `json:"paths"`   // only count requests to these paths (one per line); blank = all
	Methods   string `json:"methods"` // only these methods (space separated); blank = all
	Shared    bool   `json:"shared"`  // global zones: one counter across every host instead of per host
}

// RateLimitSettings are the global rate limits.
type RateLimitSettings struct {
	// ApplyToAll applies the global zones to every HTTP host whose own setting is "global default".
	ApplyToAll       bool            `json:"apply_to_all"`
	Zones            []RateLimitZone `json:"zones"`
	JitterPercent    int             `json:"jitter_percent"`
	SweepIntervalSec int             `json:"sweep_interval_sec"`
}

// HostRateLimit is a host's rate limit choice.
type HostRateLimit struct {
	// Mode: "" = global default, "off", "global" (the global zones even if they are not
	// applied to all hosts), "custom" (only this host's zones), "both".
	Mode  string          `json:"mode"`
	Zones []RateLimitZone `json:"zones"`
}

// ---------- request history ----------

// Request log categories.
var RequestCategories = []string{"permitted", "client_error", "server_error", "auth", "outage", "maintenance",
	"blocked_fail2ban", "blocked_crowdsec", "blocked_lan", "blocked_ip", "blocked_acl", "blocked_geoip", "blocked_ratelimit", "blocked_other"}

// RequestLogSettings control the request history database.
type RequestLogSettings struct {
	Enabled      bool     `json:"enabled"`
	Categories   []string `json:"categories"`
	RetentionSec int      `json:"retention_sec"`
	MaxRows      int      `json:"max_rows"`
	StoreQuery   bool     `json:"store_query"`
	StoreUA      bool     `json:"store_user_agent"`
}

// DefaultRequestLogSettings records everything for 30 days (at most 2 million rows).
func DefaultRequestLogSettings() RequestLogSettings {
	return RequestLogSettings{Enabled: true, Categories: append([]string{}, RequestCategories...), RetentionSec: 30 * 86400,
		MaxRows: 2000000, StoreQuery: true, StoreUA: true}
}

// Normalized fills in defaults.
func (s RequestLogSettings) Normalized() RequestLogSettings {
	if s.Categories == nil {
		s.Categories = append([]string{}, RequestCategories...)
	}
	if s.RetentionSec <= 0 {
		s.RetentionSec = 30 * 86400
	}
	if s.MaxRows < 0 {
		s.MaxRows = 0
	}
	return s
}

// HostRequestLog is a host's request history choice.
type HostRequestLog struct {
	Mode       string   `json:"mode"` // "" = global, off, custom
	Categories []string `json:"categories"`
}

// ---------- caddy-security (github.com/greenpau/caddy-security) ----------

// SecurityIdP is an OAuth 2.0 / OIDC identity provider for a portal.
type SecurityIdP struct {
	Name         string `json:"name"`
	Driver       string `json:"driver"` // generic, google, github, gitlab, azure, facebook, discord, linkedin, okta, cognito
	Realm        string `json:"realm"`
	ClientID     string `json:"client_id"`
	ClientSecret string `json:"client_secret"`
	MetadataURL  string `json:"metadata_url"`
	BaseAuthURL  string `json:"base_auth_url"`
	Scopes       string `json:"scopes"`
	DomainName   string `json:"domain_name"` // azure tenant / gitlab domain / okta domain
	Extra        string `json:"extra"`
}

// SecurityPortal is an authentication portal (sign-in page) served on its own hostname.
type SecurityPortal struct {
	ID               int64         `json:"id"`
	Name             string        `json:"name"`
	Hostname         string        `json:"hostname"`
	CookieDomain     string        `json:"cookie_domain"`
	TokenLifetimeSec int           `json:"token_lifetime_sec"`
	SigningKey       string        `json:"signing_key"`
	LocalStore       bool          `json:"local_store"`
	UserRole         string        `json:"user_role"`    // role every signed-in user gets
	AdminEmails      string        `json:"admin_emails"` // these get authp/admin
	Providers        []SecurityIdP `json:"providers"`
	Extra            string        `json:"extra"`
	// HostID is the host on Sites & Routes that serves this portal (0 = none; the portal
	// is then served on its own if its hostname is free).
	HostID int64 `json:"host_id"`
}

// PortalOfHost finds the portal a host serves.
func (c SecurityConfig) PortalOfHost(hostID int64) *SecurityPortal {
	for i := range c.Portals {
		if hostID != 0 && c.Portals[i].HostID == hostID {
			return &c.Portals[i]
		}
	}
	return nil
}

// SecurityPolicy is an authorization policy hosts can be protected with.
type SecurityPolicy struct {
	ID             int64  `json:"id"`
	Name           string `json:"name"`
	PortalID       int64  `json:"portal_id"`
	AllowRoles     string `json:"allow_roles"`
	ValidateBearer bool   `json:"validate_bearer"`
	InjectHeaders  bool   `json:"inject_headers"`
	Extra          string `json:"extra"`
}

// SecurityConfig holds every caddy-security portal and policy.
type SecurityConfig struct {
	Portals  []SecurityPortal `json:"portals"`
	Policies []SecurityPolicy `json:"policies"`
	Extra    string           `json:"extra"` // raw lines inside the global security { } block
}

// Portal finds a portal by id.
func (c SecurityConfig) Portal(id int64) *SecurityPortal {
	for i := range c.Portals {
		if c.Portals[i].ID == id {
			return &c.Portals[i]
		}
	}
	return nil
}

// Policy finds a policy by id.
func (c SecurityConfig) Policy(id int64) *SecurityPolicy {
	for i := range c.Policies {
		if c.Policies[i].ID == id {
			return &c.Policies[i]
		}
	}
	return nil
}
