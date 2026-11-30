package models

// Statistics API: a read-only JSON endpoint for other tools (Home Assistant, Grafana,
// uptime dashboards), authenticated with a token.

// StatsTypes are the global statistic groups, in display order.
var StatsTypes = []string{"caddy", "traffic", "performance", "health", "threats", "requests", "certificates", "tunnel"}

// HostStatsTypes are the per-host statistic groups.
var HostStatsTypes = []string{"traffic", "performance", "health", "requests", "threats"}

// StatsAPISettings configures the endpoint.
type StatsAPISettings struct {
	Enabled bool   `json:"enabled"`
	Token   string `json:"token"`
	// Types: global groups available through the API; HostTypes: per-host groups.
	Types     map[string]bool `json:"types"`
	HostTypes map[string]bool `json:"host_types"`
	// AllowedIPs optionally limits which addresses may call it (one IP or CIDR per line).
	AllowedIPs string `json:"allowed_ips"`
}

// DefaultStatsAPISettings: off, every group available once turned on.
func DefaultStatsAPISettings() StatsAPISettings {
	s := StatsAPISettings{Types: map[string]bool{}, HostTypes: map[string]bool{}}
	for _, t := range StatsTypes {
		s.Types[t] = true
	}
	for _, t := range HostStatsTypes {
		s.HostTypes[t] = true
	}
	return s
}

// Normalized fills in missing groups (new groups default to on) and drops unknown ones.
func (s StatsAPISettings) Normalized() StatsAPISettings {
	d := DefaultStatsAPISettings()
	types := map[string]bool{}
	for _, t := range StatsTypes {
		v, ok := s.Types[t]
		types[t] = !ok || v
	}
	hostTypes := map[string]bool{}
	for _, t := range HostStatsTypes {
		v, ok := s.HostTypes[t]
		hostTypes[t] = !ok || v
	}
	if s.Types == nil {
		types = d.Types
	}
	if s.HostTypes == nil {
		hostTypes = d.HostTypes
	}
	s.Types, s.HostTypes = types, hostTypes
	return s
}

// HostStatsAPI is a host's own setting: Mode "" follows the global host groups, "custom"
// uses Types, "off" leaves the host out of the API.
type HostStatsAPI struct {
	Mode  string   `json:"mode,omitempty"`
	Types []string `json:"types,omitempty"`
}

// Allows reports whether the host shares group t (given the global host groups).
func (h HostStatsAPI) Allows(t string, global map[string]bool) bool {
	switch h.Mode {
	case "off":
		return false
	case "custom":
		if !global[t] {
			return false
		}
		for _, x := range h.Types {
			if x == t {
				return true
			}
		}
		return false
	}
	return global[t]
}
