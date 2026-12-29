package models

import (
	"encoding/json"
	"strings"
	"time"
)

// UserPermission defines per-security-tag access for non-admin users.
type UserPermission struct {
	ID         int64  `json:"id"`
	UserID     int64  `json:"user_id"`
	Tag        string `json:"tag"`        // matches Host.SecurityTag or "*"
	Permission string `json:"permission"` // "view" or "edit"
	// Sections limits an edit permission to these host sections (empty = all).
	Sections []string `json:"sections"`
}

// User represents an application user (either from DB or the YAML superuser).
type User struct {
	ID           int64            `json:"id"`
	Username     string           `json:"username"`
	PasswordHash string           `json:"-"`
	Role         string           `json:"role"` // "admin", "editor", "viewer"
	Permissions  []UserPermission `json:"permissions,omitempty"`
	Access       *UserAccess      `json:"access,omitempty"`
	CreatedAt    time.Time        `json:"created_at"`
	UpdatedAt    time.Time        `json:"updated_at"`
	IsSuper      bool             `json:"is_super"`
}

// Session represents an authenticated user session.
type Session struct {
	ID        string    `json:"id"`
	UserID    int64     `json:"user_id"`
	Username  string    `json:"username"`
	Role      string    `json:"role"`
	ExpiresAt time.Time `json:"expires_at"`
	CreatedAt time.Time `json:"created_at"`
	// Set when the request was authenticated with an API token instead of a sign-in.
	TokenID     int64             `json:"token_id,omitempty"`
	TokenName   string            `json:"token_name,omitempty"`
	TokenScopes map[string]string `json:"token_scopes,omitempty"` // feature -> view|edit
	TokenAdmin  bool              `json:"token_admin,omitempty"`
}

// Token reports whether the session comes from an API token.
func (s *Session) Token() bool { return s != nil && s.TokenID != 0 }

// TokenAllows reports whether a token session's scopes allow level on feature
// (always true for a signed-in session).
func (s *Session) TokenAllows(feature, level string) bool {
	if !s.Token() || feature == "" {
		return true
	}
	return LevelAtLeast(s.TokenScopes[feature], level)
}

// ProxyHeaders holds individual unbundled reverse proxy header toggles.
type ProxyHeaders struct {
	Host            bool   `json:"host"`
	HostValue       string `json:"host_value,omitempty"` // default "{upstream_hostport}"
	XRealIP         bool   `json:"x_real_ip"`
	XForwardedFor   bool   `json:"x_forwarded_for"`
	XForwardedProto bool   `json:"x_forwarded_proto"`
	XForwardedHost  bool   `json:"x_forwarded_host"`
	XForwardedPort  bool   `json:"x_forwarded_port"`
	XForwardedPref  bool   `json:"x_forwarded_prefix"`
	Forwarded       bool   `json:"forwarded"`             // RFC 7239 Forwarded header
	Custom          string `json:"custom,omitempty"`      // newline-separated "Header Value" sent upstream
	CustomDown      string `json:"custom_down,omitempty"` // newline-separated "Header Value" set on responses
	// Upstream transport options (stored alongside headers in the same JSON column)
	TLSInsecureSkipVerify bool `json:"tls_insecure_skip_verify,omitempty"`
	// StreamCloseDelay keeps WebSockets and other streams open this long after a reload
	// (Caddy's stream_close_delay), so long-lived clients don't all reconnect at once.
	StreamCloseDelay string `json:"stream_close_delay,omitempty"`
}

// Host represents a Caddy site/server block (HTTP/HTTPS or L4 TCP/UDP).
type Host struct {
	ID        int64  `json:"id"`
	Name      string `json:"name"`
	Hostnames string `json:"hostnames"`
	Type      string `json:"type"` // "reverse_proxy", "static", "redirect", "custom", "l4", "status"
	Enabled   bool   `json:"enabled"`
	Pending   bool   `json:"pending"`
	Color     string `json:"color"`
	Notes     string `json:"notes"`
	// ImportNotes holds what an import (Caddyfile / Nginx Proxy Manager) could not
	// convert, kept apart from the user's own notes.
	ImportNotes      string         `json:"import_notes"`
	SecurityTag      string         `json:"security_tag"`
	Port80           bool           `json:"port_80"`
	Port443          bool           `json:"port_443"`
	CustomPorts      string         `json:"custom_ports"`
	ForceHTTPS       bool           `json:"force_https"`
	DestScheme       string         `json:"dest_scheme"`
	DestHost         string         `json:"dest_host"`
	DestPort         string         `json:"dest_port"`
	StripPrefix      string         `json:"strip_prefix"`
	PrependPrefix    string         `json:"prepend_prefix"`
	WebSocket        bool           `json:"websocket"`
	ProxyHeaders     ProxyHeaders   `json:"proxy_headers"`
	RootDir          string         `json:"root_dir"`
	BrowseEnabled    bool           `json:"browse_enabled"`
	CustomConfig     string         `json:"custom_config"`
	RedirectTo       string         `json:"redirect_to"`   // type "redirect": target URL or path (placeholders allowed)
	RedirectCode     int            `json:"redirect_code"` // type "redirect": 301, 302, 303, 307 or 308
	TLSMode          string         `json:"tls_mode"`      // "global", "internal", "custom", "off"
	TLSCertFile      string         `json:"tls_cert_file"` // for tls_mode=custom
	TLSKeyFile       string         `json:"tls_key_file"`  // for tls_mode=custom
	TLSProtocols     string         `json:"tls_protocols"` // "" = inherit the global versions, "default" (Caddy's), "tls1.2", "tls1.3", "tls1.2-tls1.3"
	TLSOnDemand      string         `json:"tls_on_demand"` // "" = inherit the global setting, "on", "off"
	HSTSEnabled      bool           `json:"hsts_enabled"`  // host-only HSTS (no includeSubDomains)
	ForwardAuthID    *int64         `json:"forward_auth_id"`
	AuthBypassPaths  string         `json:"auth_bypass_paths"`
	BasicAuthGroupID *int64         `json:"basic_auth_group_id"`
	LANOnly          bool           `json:"lan_only"`
	IPMatchType      string         `json:"ip_match_type"` // "", "remote_ip", "remote_ip_list"
	IPMatchNot       bool           `json:"ip_match_not"`
	IPMatchValues    string         `json:"ip_match_values"` // IPs/CIDRs or list file path
	GeoIPMode        string         `json:"geoip_mode"`      // "" = inherit the global filter, "none", "whitelist", "blacklist"
	GeoIPCountries   string         `json:"geoip_countries"`
	Fail2BanMode     string         `json:"fail2ban_mode"`      // "" = inherit the global setting, "on" (monitor and block), "monitor", "off"
	Fail2BanEnabled  bool           `json:"fail2ban_enabled"`   // effective: Fail2BanMode resolved against the global setting (set on load)
	Fail2BanFile     string         `json:"fail2ban_file"`      // "" = global default ban file
	CrowdSecMode     string         `json:"crowdsec_mode"`      // "" = inherit the global setting, "on", "off"
	CrowdSecEnabled  bool           `json:"crowdsec_enabled"`   // effective CrowdSec bouncer (HTTP handler or L4 matcher), set on load
	AppSecMode       string         `json:"appsec_mode"`        // CrowdSec AppSec: "" = inherit the global setting, "on", "off"
	AppSecEnabled    bool           `json:"appsec_enabled"`     // effective: AppSecMode resolved against the global setting (set on load)
	Threat           HostThreat     `json:"threat"`             // ban policy override and whitelists
	Health           HostHealth     `json:"health"`             // backend health check override
	AccessListID     *int64         `json:"access_list_id"`     // reusable IP access list
	SecurityPolicyID *int64         `json:"security_policy_id"` // caddy-security authorization policy
	RateLimit        HostRateLimit  `json:"rate_limit"`
	RequestLog       HostRequestLog `json:"request_log"`
	// StatsAPI: what the statistics API shares about this host.
	StatsAPI HostStatsAPI `json:"stats_api"`
	// StatusPage: whether and how this host appears on the public status page.
	StatusPage HostStatusPage `json:"status_page"`
	// ClientAuth requires a client certificate from the CMDdy CA (nil: not loaded or unchanged).
	ClientAuth *HostClientAuth `json:"client_auth,omitempty"`
	// Maintenance: maintenance page, schedule and bypass addresses.
	Maintenance HostMaintenance `json:"maintenance"`
	// WAF: web application firewall (inherits Global Settings unless set).
	WAF WAFSettings `json:"waf"`
	// Listeners and Upstreams are the editor's tables; Port80, Port443, CustomPorts and
	// Dest* are derived from them on save (see NormalizeEndpoints).
	Listeners   []Listener  `json:"listeners"`
	Upstreams   []Upstream  `json:"upstreams"`
	LoadBalance LoadBalance `json:"load_balance"`

	// L4 specific fields
	L4Protocol      string    `json:"l4_protocol"` // "tcp", "udp"
	L4Matcher       string    `json:"l4_matcher"`  // "any", "tls", "quic", "http", "postgres", "openvpn", "wireguard", "dns", "socks4", "socks5", "xmpp", "winbox", "proxy_protocol", "ssh", "rdp", "regexp", "custom"
	L4SNI           string    `json:"l4_sni"`
	L4ALPN          string    `json:"l4_alpn"`
	L4RegexPattern  string    `json:"l4_regex_pattern"`
	L4RegexCount    int       `json:"l4_regex_count"`
	L4ProxyProtocol string    `json:"l4_proxy_protocol"` // "", "v1", "v2"
	SortOrder       int       `json:"sort_order"`
	CreatedAt       time.Time `json:"created_at"`
	UpdatedAt       time.Time `json:"updated_at"`
}

// RouteTypeInherit is a route that serves the host's own target.
const RouteTypeInherit = "inherit"

// TypeRedirect is a host or route that answers every request with a redirect.
const TypeRedirect = "redirect"

// RedirectCodes are the status codes a redirect host or route may use.
var RedirectCodes = []int{301, 302, 303, 307, 308}

// Route represents a nested path route (or L4 route matcher) within a host.
type Route struct {
	ID          int64  `json:"id"`
	HostID      int64  `json:"host_id"`
	PathMatcher string `json:"path_matcher"`
	// PathRegex: PathMatcher is one regular expression (Caddy's path_regexp, RE2 syntax)
	// matched against the request path instead of path patterns.
	PathRegex bool `json:"path_regex"`
	// Type: "reverse_proxy", "static", "redirect", "custom", "l4", or "inherit" (serves what the host
	// serves; used to give a path its own access control, threat blocking or monitoring).
	Type            string       `json:"type"`
	DestScheme      string       `json:"dest_scheme"`
	DestHost        string       `json:"dest_host"`
	DestPort        string       `json:"dest_port"`
	StripPrefix     string       `json:"strip_prefix"`
	PrependPrefix   string       `json:"prepend_prefix"`
	WebSocket       bool         `json:"websocket"`
	ProxyHeaders    ProxyHeaders `json:"proxy_headers"`
	RootDir         string       `json:"root_dir"`
	BrowseEnabled   bool         `json:"browse_enabled"`
	CustomConfig    string       `json:"custom_config"`
	RedirectTo      string       `json:"redirect_to"`   // type "redirect": target URL or path
	RedirectCode    int          `json:"redirect_code"` // type "redirect": 301, 302, 303, 307 or 308
	ForwardAuthID   *int64       `json:"forward_auth_id"`
	AuthBypassPaths string       `json:"auth_bypass_paths"`
	// L4 route matcher fields
	L4Protocol      string `json:"l4_protocol"`
	L4Matcher       string `json:"l4_matcher"`
	L4SNI           string `json:"l4_sni"`
	L4ALPN          string `json:"l4_alpn"`
	L4RegexPattern  string `json:"l4_regex_pattern"`
	L4RegexCount    int    `json:"l4_regex_count"`
	L4ProxyProtocol string `json:"l4_proxy_protocol"`
	// AccessOverride: the route uses Access instead of the host's access control.
	AccessOverride bool        `json:"access_override"`
	Access         RouteAccess `json:"access"`
	// ThreatOverride: the route uses Access's threat blocking (fail2ban, CrowdSec,
	// country filter) instead of the host's, whether or not AccessOverride is on.
	ThreatOverride bool `json:"threat_override"`
	// Notes are written as a comment above the route.
	Notes string `json:"notes"`
	// WAF: the route's firewall (inherits the host's unless set).
	WAF WAFSettings `json:"waf"`
	// Upstreams and LoadBalance work like the host's (several backends, load balancing,
	// passive health). DestScheme/DestHost/DestPort mirror the enabled upstreams.
	Upstreams   []Upstream  `json:"upstreams,omitempty"`
	LoadBalance LoadBalance `json:"load_balance"`
	// Health is the route's backend health check. Mode "" follows the host's check; a route
	// whose upstreams are the host's is covered by the host's check and isn't checked again.
	Health HostHealth `json:"health"`
	// RequestLog is the route's request history choice (Mode "" follows the host).
	RequestLog HostRequestLog `json:"request_log"`
	// Disabled routes stay saved but are left out of the Caddyfile.
	Disabled  bool      `json:"disabled"`
	SortOrder int       `json:"sort_order"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

// CustomBlock represents user-injected Caddyfile directives.
type CustomBlock struct {
	ID        int64     `json:"id"`
	HostID    int64     `json:"host_id"`
	RouteID   *int64    `json:"route_id"`
	AnchorRef string    `json:"anchor_ref"`
	LineIndex int       `json:"line_index"`
	Content   string    `json:"content"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

// ForwardAuthProvider represents a forward auth configuration.
type ForwardAuthProvider struct {
	ID           int64  `json:"id"`
	Name         string `json:"name"`
	URL          string `json:"url"`
	AuthPath     string `json:"auth_path"`
	TrustHeaders string `json:"trust_headers"`
	ProxyPaths   string `json:"proxy_paths"`  // paths sent straight to the auth server on every protected host (e.g. /outpost.goauthentik.io/*)
	HealthCheck  bool   `json:"health_check"` // check the auth server and show a "sign-in unavailable" page when it is down
	// HealthPath is the path Caddy checks on the auth server ("" = the preset's, or passive checks only).
	HealthPath string `json:"health_path"`
	Preset     string `json:"preset"`
	// LoginRedirect sends visitors the auth server answers 401 for to this URL (oauth2-proxy style).
	LoginRedirect string `json:"login_redirect"`
	// ExtraConfig holds extra lines for the forward_auth block (e.g. header_up X-Forwarded-Uri {uri}).
	ExtraConfig string    `json:"extra_config"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
}

// BasicAuthUser represents a single user entry inside an inline BasicAuthGroup.
type BasicAuthUser struct {
	Username     string `json:"username"`
	Password     string `json:"password,omitempty"` // plaintext input only when creating/updating
	PasswordHash string `json:"password_hash,omitempty"`
}

// BasicAuthGroup represents a reusable group of Basic Auth users rendered as a Caddyfile snippet.
type BasicAuthGroup struct {
	ID          int64           `json:"id"`
	Name        string          `json:"name"`
	SourceType  string          `json:"source_type"` // "inline" or "file"
	FileName    string          `json:"file_name"`   // relative .basicauth filename in dataDir
	FileContent string          `json:"file_content,omitempty"`
	Users       []BasicAuthUser `json:"users"`
	CreatedAt   time.Time       `json:"created_at"`
	UpdatedAt   time.Time       `json:"updated_at"`
}

// TLSConfig holds global TLS/ACME configuration.
type TLSConfig struct {
	ID             int64  `json:"id"`
	AcmeEmail      string `json:"acme_email"`
	CertAuthority  string `json:"cert_authority"`
	DNSProvider    string `json:"dns_provider"`
	DNSCredentials string `json:"dns_credentials"`
	// ACMEProfile asks Let's Encrypt for a certificate profile: "" or "classic" (90 days),
	// "tlsserver", or "shortlived" (about 6 days). Only used with Let's Encrypt.
	ACMEProfile string `json:"acme_profile"`
	// RenewalWindowRatio is Caddy's renewal_window_ratio: renew when this share of a
	// certificate's lifetime is left (0 = Caddy's default, 1/3).
	RenewalWindowRatio float64 `json:"renewal_window_ratio"`
	// DNSProviderID is the default DNS-01 provider (DNSProviderConfig); DNSProvider and
	// DNSCredentials hold a copy of its type and credentials.
	DNSProviderID int64 `json:"dns_provider_id"`
	// TLSProtocols are the TLS versions hosts that inherit them allow: "" (Caddy's
	// default), "tls1.2", "tls1.3" or "tls1.2-tls1.3".
	TLSProtocols string `json:"tls_protocols"`
	// OnDemand issues certificates during the first TLS handshake for hosts that inherit
	// the setting. CMDdy's ask endpoint approves names of such hosts, at most
	// OnDemandBurst approvals per OnDemandInterval seconds (0 = no limit).
	OnDemand         bool `json:"on_demand"`
	OnDemandInterval int  `json:"on_demand_interval"`
	OnDemandBurst    int  `json:"on_demand_burst"`
	// Resolvers are the DNS servers (IP, optional :port) Caddy uses for TLS lookups such as
	// DNS-01 propagation checks (Caddy's tls_resolvers). Empty = the operating system's.
	Resolvers []string `json:"resolvers"`
}

// TLSProtocolOptions lists the TLS version choices (global; hosts also allow "default").
var TLSProtocolOptions = []string{"", "tls1.2", "tls1.3", "tls1.2-tls1.3"}

// HostTLSProtocols is the TLS version setting a host uses: its own, or the global one
// when it inherits ("" = Caddy's default).
func HostTLSProtocols(h *Host, tc *TLSConfig) string {
	switch h.TLSProtocols {
	case "":
		if tc != nil {
			return tc.TLSProtocols
		}
		return ""
	case "default":
		return ""
	}
	return h.TLSProtocols
}

// ResolveFail2Ban sets Fail2BanEnabled from the host's fail2ban mode and the global
// "every host" setting. L4 hosts never use fail2ban (it is an HTTP matcher).
func (h *Host) ResolveFail2Ban(allHosts bool) {
	h.Fail2BanEnabled = modeOn(h.Fail2BanMode, allHosts) && h.Type != "l4"
}

// Fail2BanCounts reports whether failed requests to the host count towards a ban: when it
// blocks banned clients, or only monitors.
func (h *Host) Fail2BanCounts() bool { return h.Fail2BanEnabled || h.Fail2BanMode == "monitor" }

// Fail2BanIgnored reports whether the ban engine skips the host's requests altogether,
// scanner detection included: fail2ban is off and no route turns it on for itself.
func (h *Host) Fail2BanIgnored() bool { return h.Fail2BanMode == "off" && !h.Fail2BanEnabled }

// GlobalBans reports whether the host drops clients banned on every host (host_id 0).
// A host that inherits fail2ban always does; only one set to "on" may leave them out.
func (h *Host) GlobalBans() bool {
	return !(h.Fail2BanMode == "on" && h.Threat.ExcludeGlobalBans)
}

// ResolveCrowdSec sets CrowdSecEnabled from the host's CrowdSec mode and the global
// "every host" setting (HTTP and L4 hosts alike).
func (h *Host) ResolveCrowdSec(allHosts bool) {
	h.CrowdSecEnabled = modeOn(h.CrowdSecMode, allHosts)
}

// ResolveAppSec sets AppSecEnabled from the host's AppSec mode and the global "every
// host" setting. L4 hosts have no HTTP requests to inspect.
func (h *Host) ResolveAppSec(allHosts bool) {
	h.AppSecEnabled = modeOn(h.AppSecMode, allHosts) && h.Type != "l4"
}

// modeOn resolves an inherit ("") / "on" / "off" choice against the global setting.
// fail2ban's "monitor" watches without blocking, so it is not on.
func modeOn(mode string, global bool) bool {
	switch mode {
	case "on":
		return true
	case "off", "monitor":
		return false
	}
	return global
}

// UnmarshalJSON accepts host JSON written before fail2ban_mode and crowdsec_mode
// existed. Without the mode, its *_enabled true becomes "on" and false lifts an "on"
// (the host inherits again); with neither, a host decoded onto a stored one keeps its mode.
func (h *Host) UnmarshalJSON(b []byte) error {
	type plain Host
	aux := struct {
		*plain
		F2BMode *string `json:"fail2ban_mode"`
		F2BOn   *bool   `json:"fail2ban_enabled"`
		CSMode  *string `json:"crowdsec_mode"`
		CSOn    *bool   `json:"crowdsec_enabled"`
	}{plain: (*plain)(h)}
	if err := json.Unmarshal(b, &aux); err != nil {
		return err
	}
	h.Fail2BanMode = legacyMode(h.Fail2BanMode, aux.F2BMode, aux.F2BOn, &h.Fail2BanEnabled)
	h.CrowdSecMode = legacyMode(h.CrowdSecMode, aux.CSMode, aux.CSOn, &h.CrowdSecEnabled)
	return nil
}

// legacyMode picks a host's inherit/on/off mode from decoded JSON (see UnmarshalJSON).
func legacyMode(cur string, mode *string, enabled *bool, effective *bool) string {
	if enabled != nil {
		*effective = *enabled
	}
	switch {
	case mode != nil:
		return *mode
	case enabled != nil && *enabled:
		return "on"
	case enabled != nil && cur == "on":
		return ""
	}
	return cur
}

// HostOnDemand reports whether a host gets its certificates with on-demand TLS.
// Hosts with their own certificate files or TLS off never do.
func HostOnDemand(h *Host, tc *TLSConfig) bool {
	if h.TLSMode == "custom" || h.TLSMode == "off" {
		return false
	}
	switch h.TLSOnDemand {
	case "on":
		return true
	case "off":
		return false
	}
	return tc != nil && tc.OnDemand
}

// CustomCert is a certificate imported from an external source (pasted or uploaded PEM).
// Caddy can't renew it; CMDdy warns before it expires.
type CustomCert struct {
	ID        int64     `json:"id"`
	Name      string    `json:"name"`
	CertFile  string    `json:"cert_file"`
	KeyFile   string    `json:"key_file"`
	Subject   string    `json:"subject"`
	Names     []string  `json:"names"`
	Issuer    string    `json:"issuer"`
	NotBefore time.Time `json:"not_before"`
	NotAfter  time.Time `json:"not_after"`
	CreatedAt time.Time `json:"created_at"`
}

// DNSProviderConfig is one configured DNS-01 challenge provider (several can exist).
type DNSProviderConfig struct {
	ID          int64     `json:"id"`
	Name        string    `json:"name"`
	Provider    string    `json:"provider"`    // caddy-dns module name, e.g. cloudflare
	Credentials string    `json:"credentials"` // JSON object of the provider's fields
	CreatedAt   time.Time `json:"created_at"`
}

// RenewRatio is the renewal window Caddy uses: the configured ratio or its default of 1/3.
func (t *TLSConfig) RenewRatio() float64 {
	if t == nil || t.RenewalWindowRatio <= 0 || t.RenewalWindowRatio >= 1 {
		return 1.0 / 3
	}
	return t.RenewalWindowRatio
}

// ACMEProfiles lists the Let's Encrypt profiles CMDdy offers.
var ACMEProfiles = []string{"", "classic", "tlsserver", "shortlived"}

// PublicACME reports whether Caddy may ask a public certificate authority (Let's
// Encrypt, ZeroSSL) for certificates. That needs an ACME email or a DNS-01 provider,
// and the authority not set to "local". Otherwise every automatic certificate comes
// from Caddy's own local CA, so an instance that isn't reachable from the internet
// doesn't hammer Let's Encrypt with failing challenges.
func (t *TLSConfig) PublicACME() bool {
	if t == nil || t.CertAuthority == "local" {
		return false
	}
	return strings.TrimSpace(t.AcmeEmail) != "" || strings.TrimSpace(t.DNSProvider) != ""
}

// GlobalSettings holds global HTTP upgrade and unknown-host handling settings.
type GlobalSettings struct {
	ID                     int64  `json:"id"`
	GlobalForceHTTPS       bool   `json:"global_force_https"`
	UnknownHostAction      string `json:"unknown_host_action"` // "none", "404", "page", "redirect", "444", "html"
	UnknownHostRedirectURL string `json:"unknown_host_redirect_url"`
	UnknownHostHTML        string `json:"unknown_host_html"`
	GeoIPDBPath            string `json:"geoip_db_path"`
	// GeoIPMode / GeoIPCountries are the global country filter every host inherits
	// unless it sets its own ("" = off, "whitelist" or "blacklist").
	GeoIPMode      string `json:"geoip_mode"`
	GeoIPCountries string `json:"geoip_countries"`
	// fail2ban (github.com/Javex/caddy-fail2ban): default ban file for hosts that enable it
	Fail2BanFile string `json:"fail2ban_file"`
	// Fail2BanAllHosts turns fail2ban blocking on for every HTTP host that inherits it
	// (host fail2ban_mode ""); hosts set to "on", "monitor" or "off" decide for themselves.
	Fail2BanAllHosts bool `json:"fail2ban_all_hosts"`
	// CrowdSecAllHosts turns the CrowdSec bouncer on for every host that inherits it
	// (host crowdsec_mode ""); hosts set to "on" or "off" decide for themselves.
	CrowdSecAllHosts bool `json:"crowdsec_all_hosts"`
	// CrowdSec bouncer app (github.com/hslatman/caddy-crowdsec-bouncer)
	CrowdSecAPIURL         string `json:"crowdsec_api_url"`
	CrowdSecAPIKey         string `json:"crowdsec_api_key"`
	CrowdSecTickerInterval string `json:"crowdsec_ticker_interval"`
	// CrowdSec AppSec, CrowdSec's web application firewall. AppSecAllHosts turns it on for
	// every HTTP host that inherits it (host appsec_mode "") and for unknown hostnames.
	// AppSecFailOpen lets requests through while AppSec can't be reached.
	AppSecAllHosts bool   `json:"appsec_all_hosts"`
	AppSecURL      string `json:"appsec_url"`
	AppSecFailOpen bool   `json:"appsec_fail_open"`
	// StorageDir overrides Caddy's certificate storage folder ("" = Caddy's default)
	StorageDir string `json:"storage_dir"`
	// Threat holds the ban engine, whitelists, CrowdSec management and GeoIP download options.
	Threat ThreatSettings `json:"threat"`
	// Caddy process supervision (do not affect the generated Caddyfile)
	AutoStartCaddy      bool `json:"auto_start_caddy"`
	AutoRestartCaddy    bool `json:"auto_restart_caddy"`
	RestartMaxAttempts  int  `json:"restart_max_attempts"` // consecutive attempts before giving up (0 = unlimited)
	RestartDelaySeconds int  `json:"restart_delay_seconds"`
	// Log files under <data>/logs, each "off", "standard" (text) or "json": Caddy's messages,
	// its requests (what CrowdSec reads, as json) and CMDdy's own log ("" = not chosen yet).
	CaddyAppLog    string `json:"caddy_app_log"`
	CaddyAccessLog string `json:"caddy_access_log"`
	CMDdyLog       string `json:"cmddy_log"`
	// CaddyMemLimit is Caddy's GOMEMLIMIT: "<n>MB", "<n>%" of the system's memory, or "" (none).
	CaddyMemLimit string `json:"caddy_mem_limit"`
	CaddyBinary   string `json:"caddy_binary"` // build in <data>/bin to use; "" = caddy_bin from config.yaml
	PendingReload bool   `json:"pending_reload"`
	// HTTPPort / HTTPSPort are Caddy's main ports for plain HTTP and HTTPS (0 = the
	// default from config.yaml, else 80 and 443). Hosts' "port 80 / 443" options use them.
	HTTPPort  int `json:"http_port"`
	HTTPSPort int `json:"https_port"`
	// TrustedProxies are upstream proxies (IP / CIDR, or private_ranges; one per line) whose
	// X-Forwarded-For Caddy believes, so the client IP is the visitor's, not the proxy's.
	TrustedProxies string `json:"trusted_proxies"`
}

// WildcardCert is a *.domain certificate obtained via DNS-01 and shared by every host
// whose hostname is a direct subdomain of Domain (Caddy's auto_https prefer_wildcard).
type WildcardCert struct {
	ID        int64     `json:"id"`
	Domain    string    `json:"domain"` // base domain, e.g. example.com (certificate is *.example.com)
	Enabled   bool      `json:"enabled"`
	Notes     string    `json:"notes"`
	CreatedAt time.Time `json:"created_at"`
	// DNSProviderID picks the DNS-01 provider (0 = none picked: the default one, if any).
	DNSProviderID int64 `json:"dns_provider_id"`
}

// CaddyPlugin represents a Go module dependency for custom Caddy builds.
type CaddyPlugin struct {
	ID         int64     `json:"id"`
	ModulePath string    `json:"module_path"`
	Version    string    `json:"version"`
	Enabled    bool      `json:"enabled"`
	CreatedAt  time.Time `json:"created_at"`
}

// AuditLog represents a persistent audit trail entry.
type AuditLog struct {
	ID        int64     `json:"id"`
	UserID    *int64    `json:"user_id"`
	Username  string    `json:"username"`
	Action    string    `json:"action"`
	Details   string    `json:"details"`
	CreatedAt time.Time `json:"created_at"`
}

// CaddyStatus represents the live state of the Caddy process.
type CaddyStatus struct {
	Running       bool      `json:"running"`
	PID           int       `json:"pid"`
	StartedAt     time.Time `json:"started_at,omitempty"`
	Uptime        string    `json:"uptime"`
	PendingReload bool      `json:"pending_reload"`
}

// SiteStats holds per-host traffic statistics.
type SiteStats struct {
	HostID       int64   `json:"host_id"`
	HostName     string  `json:"host_name"`
	Hostnames    string  `json:"hostnames"`
	Accesses     float64 `json:"accesses"`
	Bandwidth    float64 `json:"bandwidth"`
	Errors       float64 `json:"errors"`
	AvgLatencyMs float64 `json:"avg_latency_ms"`
	LastAccess   string  `json:"last_access,omitempty"`
}

// SplitList splits a multi-value field. Values are stored one per line; commas are
// also accepted so older (comma-separated) data keeps working.
func SplitList(s string) []string {
	var out []string
	for _, line := range strings.Split(strings.ReplaceAll(s, "\r\n", "\n"), "\n") {
		for _, v := range strings.Split(line, ",") {
			if v = strings.TrimSpace(v); v != "" {
				out = append(out, v)
			}
		}
	}
	return out
}

// SplitTags returns a host's security tags (one per line), without duplicates.
func SplitTags(s string) []string {
	seen := map[string]bool{}
	var out []string
	for _, t := range SplitList(s) {
		if k := strings.ToLower(t); !seen[k] {
			seen[k] = true
			out = append(out, t)
		}
	}
	return out
}

// JoinLines normalises a multi-value field to one value per line.
func JoinLines(vals []string) string { return strings.Join(vals, "\n") }

// EffectiveGeoIP resolves a host's (or route's) country filter: "" / "inherit" use the
// global filter, "none" turns it off. Returns the normalised mode ("whitelist" or
// "blacklist") and the countries, or "" when no filter applies.
func EffectiveGeoIP(mode, countries string, gs *GlobalSettings) (string, string) {
	m := strings.ToLower(strings.TrimSpace(mode))
	if m == "" || m == "inherit" {
		if gs == nil {
			return "", ""
		}
		m, countries = strings.ToLower(strings.TrimSpace(gs.GeoIPMode)), gs.GeoIPCountries
	}
	switch m {
	case "whitelist", "allow":
		m = "whitelist"
	case "blacklist", "deny":
		m = "blacklist"
	default:
		return "", ""
	}
	if strings.TrimSpace(countries) == "" {
		return "", ""
	}
	return m, countries
}

// SiteListSettings choose which parts of each host the Sites & Routes list shows. The
// selection checkbox, name, health badge and buttons are always shown.
type SiteListSettings struct {
	Notes       bool `json:"notes"`
	Badges      bool `json:"badges"`
	Ports       bool `json:"ports"`
	Type        bool `json:"type"`
	Destination bool `json:"destination"`
	Stats       bool `json:"stats"`
	// Routes lists each host's nested routes under it, with the same parts.
	Routes bool `json:"routes"`
}

// DefaultSiteListSettings shows everything except the nested routes.
func DefaultSiteListSettings() SiteListSettings {
	return SiteListSettings{Notes: true, Badges: true, Ports: true, Type: true, Destination: true, Stats: true}
}
