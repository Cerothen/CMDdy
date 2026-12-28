package models

import (
	"fmt"
	"net/netip"
	"strings"
	"time"
)

// BanPolicy is the fail2ban-style policy of CMDdy's built-in ban engine.
type BanPolicy struct {
	MaxRetry    int    `json:"max_retry"`    // failures allowed within FindTime before a ban
	FindTime    int    `json:"find_time"`    // seconds
	BanTime     int    `json:"ban_time"`     // seconds; 0 = permanent
	StatusCodes string `json:"status_codes"` // response codes that count as failures, one per line (e.g. 401, 403, 4xx)
	Paths       string `json:"paths"`        // request paths that always count (one per line, * wildcard)
}

// DefaultBanPolicy mirrors fail2ban's defaults (5 failures in 10 minutes, 1 hour ban).
func DefaultBanPolicy() BanPolicy {
	return BanPolicy{MaxRetry: 5, FindTime: 600, BanTime: 3600, StatusCodes: "401\n403"}
}

// ThreatSettings are the global fail2ban / CrowdSec options (stored as JSON).
type ThreatSettings struct {
	EngineEnabled bool      `json:"engine_enabled"` // built-in ban engine watching Caddy's access logs
	Policy        BanPolicy `json:"policy"`
	BanScope      string    `json:"ban_scope"`    // "all" (ban on every fail2ban host) or "host"
	IgnoreIPs     string    `json:"ignore_ips"`   // never banned / blocked by fail2ban (one per line)
	IgnoreLAN     bool      `json:"ignore_lan"`   // never ban private / loopback addresses
	MaxBanTime    int       `json:"max_ban_time"` // seconds; repeat offenders get double the previous ban up to this (0 = no increase)
	// Fail2BanResponse is what a banned client gets: "abort" (close the connection, default) or "403".
	Fail2BanResponse string `json:"fail2ban_response"`
	// Scanner bans clients that probe for secrets or sweep paths and hostnames.
	Scanner ScannerPolicy `json:"scanner"`

	CrowdSecMachineID       string `json:"crowdsec_machine_id"`       // watcher login for managing decisions
	CrowdSecMachinePassword string `json:"crowdsec_machine_password"` // masked in API responses
	CrowdSecIgnoreIPs       string `json:"crowdsec_ignore_ips"`       // never blocked by the bouncer (one per line)
	CrowdSecBanDuration     string `json:"crowdsec_ban_duration"`     // default duration of manual bans, e.g. 4h
	// CrowdSecResponse is what a client with a ban decision gets: "403" (default) or "abort".
	CrowdSecResponse string `json:"crowdsec_response"`
	// GeoIPResponse is what a client outside the country filter gets: "403" (default) or "abort".
	GeoIPResponse string `json:"geoip_response"`

	MaxMindAccountID  string `json:"maxmind_account_id"`
	MaxMindLicenseKey string `json:"maxmind_license_key"` // masked in API responses
	// GeoIPUpdateDays downloads a database CMDdy downloaded again once it is this many days
	// old (one of GeoIPUpdateChoices; 0 = never).
	GeoIPUpdateDays int `json:"geoip_update_days"`
}

// GeoIPUpdateChoices are the allowed automatic GeoIP database update intervals, in days.
var GeoIPUpdateChoices = []int{0, 1, 4, 7, 14, 30}

// ScannerPolicy is the scanner detection of the built-in ban engine. It watches every HTTP
// host (and unknown hostnames) and bans offenders on every fail2ban host. A threshold of 0
// turns that check off.
type ScannerPolicy struct {
	Enabled      bool   `json:"enabled"`
	Window       int    `json:"window"`        // seconds
	ProbeHits    int    `json:"probe_hits"`    // requests to probe paths before a ban
	ProbePaths   string `json:"probe_paths"`   // one per line, * wildcard
	NotFound     int    `json:"not_found"`     // distinct paths answered 404 before a ban
	UnknownHosts int    `json:"unknown_hosts"` // requests to hostnames, IPs or ports no host serves
	BanTime      int    `json:"ban_time"`      // seconds; 0 = permanent
	// MissingPHP counts a .php path answered 404 as a request to a probe path.
	MissingPHP bool `json:"missing_php"`
	// SpareActive leaves the missing paths of a client uncounted while it has at least
	// ActiveRequests successful requests within the window.
	SpareActive bool `json:"spare_active"`
	// BanAgents bans a client on its first request when its user agent contains an entry of
	// Agents (one per line, * wildcard, any case).
	BanAgents bool   `json:"ban_agents"`
	Agents    string `json:"agents"`
	// GroupPrefix counts the IPv4 addresses of one network of this prefix length together
	// (8-32; 0 = every address on its own). IPv6 addresses are then grouped by /64.
	GroupPrefix int `json:"group_prefix"`
}

// ActiveRequests is how many successful requests make a client an active visitor (see
// ScannerPolicy.SpareActive).
const ActiveRequests = 20

// Group is the network whose addresses are counted together with ip, or ip itself when
// grouping is off.
func (sc ScannerPolicy) Group(ip string) string {
	a, err := netip.ParseAddr(ip)
	if err != nil || sc.GroupPrefix <= 0 {
		return ip
	}
	a = a.Unmap()
	bits := 64
	if a.Is4() {
		bits = sc.GroupPrefix
	}
	p, err := a.Prefix(bits)
	if err != nil || bits == a.BitLen() {
		return ip
	}
	return p.String()
}

// DefaultScannerAgents name themselves in the user agent of internet-wide scanners and
// attack tools. General HTTP clients (curl, python-requests, Go) are left out: normal
// programs use them too.
const DefaultScannerAgents = `ModatScanner
CensysInspect
zgrab
Palo Alto Networks
Expanse
InternetMeasurement
l9explore
l9tcpid
l9scan
LeakIX
masscan
Nmap Scripting Engine
Nuclei
Nikto
sqlmap
WPScan
gobuster
feroxbuster
DirBuster
Fuzz Faster U Fool
CauriScan
dragonmisconfig
bissa-nemesiis`

// DefaultProbePaths are paths no real visitor asks for: secrets, VCS folders and debug pages.
const DefaultProbePaths = `*/.env*
*/.git/*
*/.svn/*
*/.hg/*
*/.aws/*
*/.ssh/*
*/.config/gcloud/*
*/.ds_store
*/.htpasswd
*/.vscode/sftp.json
*/wp-config.php.*
*phpinfo*
*/info.php
*/vendor/phpunit/*
*application_default_credentials.json
*/service-account.json
*/gcp-key.json
*/firebase-adminsdk*.json
*/etc/passwd`

// DefaultScannerPolicy: 3 probe requests, 30 missing paths or 5 unknown-host requests from
// one /24 network in 5 minutes, or a known scanner's user agent, ban for a day.
func DefaultScannerPolicy() ScannerPolicy {
	return ScannerPolicy{Enabled: true, Window: 300, ProbeHits: 3, ProbePaths: DefaultProbePaths, NotFound: 30, UnknownHosts: 5, BanTime: 86400,
		MissingPHP: true, BanAgents: true, Agents: DefaultScannerAgents, GroupPrefix: 24}
}

// DefaultThreatSettings is used when nothing has been saved yet.
func DefaultThreatSettings() ThreatSettings {
	return ThreatSettings{EngineEnabled: true, Policy: DefaultBanPolicy(), BanScope: "all", IgnoreLAN: true, CrowdSecBanDuration: "4h",
		Scanner: DefaultScannerPolicy()}
}

// LogsUnknownHosts reports whether requests to unknown hostnames must be logged so the ban
// engine can count them.
func (ts ThreatSettings) LogsUnknownHosts() bool {
	return ts.EngineEnabled && ts.Scanner.Enabled && ts.Scanner.UnknownHosts > 0
}

// BlockResponse normalises a block response setting to "403" or "abort"; anything else is def.
func BlockResponse(v, def string) string {
	switch v {
	case "403", "abort":
		return v
	}
	return def
}

// HostThreat are a host's fail2ban / CrowdSec overrides (stored as JSON on the host).
type HostThreat struct {
	OverridePolicy    bool      `json:"override_policy"`
	Policy            BanPolicy `json:"policy"`
	IgnoreIPs         string    `json:"ignore_ips"`          // extra fail2ban whitelist for this host
	CrowdSecIgnoreIPs string    `json:"crowdsec_ignore_ips"` // extra CrowdSec whitelist for this host
	// ExcludeGlobalBans leaves out the bans that apply to every host (host_id 0), so only
	// this host's own bans are dropped. Only honoured with fail2ban set to "on".
	ExcludeGlobalBans bool `json:"exclude_global_bans"`
}

// Ban is an IP blocked by the built-in ban engine (or by hand).
type Ban struct {
	ID         int64      `json:"id"`
	IP         string     `json:"ip"`
	HostID     int64      `json:"host_id"` // 0 = every host with fail2ban enabled
	HostName   string     `json:"host_name,omitempty"`
	Reason     string     `json:"reason"`
	Source     string     `json:"source"` // auto, scanner, manual
	Failures   int        `json:"failures"`
	CreatedAt  time.Time  `json:"created_at"`
	ExpiresAt  *time.Time `json:"expires_at"` // nil = permanent
	UnbannedAt *time.Time `json:"unbanned_at,omitempty"`
	UnbannedBy string     `json:"unbanned_by,omitempty"`
}

// IsRange reports whether the ban covers a CIDR range rather than one address.
func (b Ban) IsRange() bool { return strings.Contains(b.IP, "/") }

// Covers reports whether ip is the banned address or lies inside the banned range.
func (b Ban) Covers(ip string) bool {
	if !b.IsRange() {
		return b.IP == ip
	}
	p, err := netip.ParsePrefix(b.IP)
	a, aerr := netip.ParseAddr(ip)
	return err == nil && aerr == nil && p.Contains(a.Unmap())
}

// NormalizeBanTarget parses an IP address or a CIDR range (203.0.113.0/24, 2001:db8::/48)
// to ban. A range is stored with its host bits cleared; a single-address range (/32,
// /128) becomes a plain address. Ranges of everything (/0) are refused.
func NormalizeBanTarget(s string) (string, error) {
	s = strings.TrimSpace(s)
	if !strings.Contains(s, "/") {
		a, err := netip.ParseAddr(s)
		if err != nil || a.Zone() != "" {
			return "", fmt.Errorf("%q is not an IP address or CIDR range", s)
		}
		return a.Unmap().String(), nil
	}
	p, err := netip.ParsePrefix(s)
	if err != nil {
		return "", fmt.Errorf("%q is not an IP address or CIDR range", s)
	}
	if p.Addr().Is4In6() {
		if p.Bits() < 96 {
			return "", fmt.Errorf("%q is not an IP address or CIDR range", s)
		}
		p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
	}
	if p.Bits() == 0 {
		return "", fmt.Errorf("%q would ban every address", s)
	}
	p = p.Masked()
	if p.Bits() == p.Addr().BitLen() {
		return p.Addr().String(), nil
	}
	return p.String(), nil
}

// Active reports whether the ban is in force at t.
func (b Ban) Active(t time.Time) bool {
	if b.UnbannedAt != nil {
		return false
	}
	return b.ExpiresAt == nil || b.ExpiresAt.After(t)
}
