package models

import "time"

// Local DNS sync: host overrides on LAN DNS servers that point CMDdy's hostnames at its LAN IP.
const (
	LocalDNSIPAuto   = "auto"
	LocalDNSIPManual = "manual"

	LocalDNSInclude = "include" // only the listed hosts
	LocalDNSExclude = "exclude" // every host except the listed ones

	DefaultLocalDNSInterval = 900
)

// LocalDNSSettings are the LAN address settings shared by every server.
type LocalDNSSettings struct {
	IPMode string `json:"ip_mode"`
	IPv4   string `json:"ipv4"`
	IPv6   string `json:"ipv6"` // optional, always typed (no AAAA records when blank)
}

// LocalDNSServer is one DNS server CMDdy keeps host overrides on.
type LocalDNSServer struct {
	ID       string            `json:"id"`
	Name     string            `json:"name"`
	Provider string            `json:"provider"`
	Enabled  bool              `json:"enabled"`
	URL      string            `json:"url"`
	Config   map[string]string `json:"config"`
	IPv4     string            `json:"ipv4"` // overrides the global IPv4 ('' = global)
	IPv6     string            `json:"ipv6"` // overrides the global IPv6 ('' = global)
	Notes    string            `json:"notes"`
	// Host selection and schedule, per server.
	HostMode        string     `json:"host_mode"`
	HostIDs         []int64    `json:"host_ids"`
	Wildcards       []string   `json:"wildcards"`        // *.example.com names to sync as well
	IntervalSeconds int        `json:"interval_seconds"` // 0 = manual and after apply only
	SyncOnApply     bool       `json:"sync_on_apply"`
	LastSync        *time.Time `json:"last_sync,omitempty"`
	LastErr         string     `json:"last_error"`
}

// LocalDNSRecord is a record CMDdy created on a server (the ownership ledger):
// only these are ever changed or removed.
type LocalDNSRecord struct {
	ServerID  string    `json:"server_id"`
	Server    string    `json:"server,omitempty"`
	Hostname  string    `json:"hostname"`
	Type      string    `json:"type"` // A or AAAA
	Value     string    `json:"value"`
	RemoteID  string    `json:"remote_id,omitempty"`
	CreatedAt time.Time `json:"created_at"`
}
