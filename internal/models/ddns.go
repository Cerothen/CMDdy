package models

import "time"

// Dynamic DNS: CMDdy finds its public IP (IP lookup providers) and keeps DNS records at
// a DNS host pointing at it (DDNS updaters).
const (
	DDNSLookupHTTP   = "http"
	DDNSLookupTunnel = "tunnel" // asked on the SSH tunnel's server

	DDNSExtractAuto  = "auto"
	DDNSExtractRegex = "regex"
	DDNSExtractJSON  = "json"

	DDNSMethodLibdns  = "libdns"  // a DNS host's API (github.com/libdns)
	DDNSMethodDynDNS2 = "dyndns2" // /nic/update (No-IP, Dynu, ...)
	DDNSMethodHTTP    = "http"    // a custom URL

	DefaultDDNSInterval = 300
	DefaultDDNSDrift    = 6
	DefaultDDNSHistory  = 90
)

// DDNSSettings are the shared Dynamic DNS settings.
type DDNSSettings struct {
	IntervalSeconds int  `json:"interval_seconds"` // how often the public IP is checked
	DriftHours      int  `json:"drift_hours"`      // records are re-read and fixed this often (0 = never)
	CrossCheck      bool `json:"cross_check"`      // two lookups must agree before an update
	HistoryDays     int  `json:"history_days"`     // IP change history kept
}

// DDNSLookup is one way to learn the public IP.
type DDNSLookup struct {
	ID            string            `json:"id"`
	Name          string            `json:"name"`
	Kind          string            `json:"kind"`
	Family        int               `json:"family"` // 4 or 6
	URL           string            `json:"url"`
	Method        string            `json:"method"` // GET or POST
	Headers       map[string]string `json:"headers"`
	Body          string            `json:"body"`
	Extract       string            `json:"extract"`
	Pattern       string            `json:"pattern"` // regex or JSON path
	AllowInternal bool              `json:"allow_internal"`
	Enabled       bool              `json:"enabled"`
	Timeout       int               `json:"timeout_seconds"`
}

// DDNSRecord is a record name an updater keeps pointing at the public IP.
type DDNSRecord struct {
	Name string `json:"name"` // fully qualified
	Type string `json:"type"` // A or AAAA
}

// DDNSUpdater keeps records at one DNS host up to date.
type DDNSUpdater struct {
	ID            string            `json:"id"`
	Name          string            `json:"name"`
	Enabled       bool              `json:"enabled"`
	Method        string            `json:"method"`
	DNSProviderID int64             `json:"dns_provider_id"` // credentials from Certificates (0 = static)
	Provider      string            `json:"provider"`        // libdns provider (method libdns)
	Config        map[string]string `json:"config"`          // static credentials / method settings
	Zone          string            `json:"zone"`
	TTL           int               `json:"ttl"`
	LookupID      string            `json:"lookup_id"` // '' = the lookups in order
	Records       []DDNSRecord      `json:"records"`
	Notes         string            `json:"notes"`
	LastIPv4      string            `json:"last_ipv4"`
	LastIPv6      string            `json:"last_ipv6"`
	LastUpdate    *time.Time        `json:"last_update,omitempty"`
	LastErr       string            `json:"last_error"`
}

// DDNSIPChange is one change of the public IP.
type DDNSIPChange struct {
	Time   time.Time `json:"time"`
	Family int       `json:"family"`
	Old    string    `json:"old"`
	New    string    `json:"new"`
	Source string    `json:"source"`
}
