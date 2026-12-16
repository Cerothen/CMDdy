package models

import "encoding/json"

// RouteAccess is the access control a route uses instead of its host's when
// Route.AccessOverride is on; its threat blocking fields (GeoIP*, Fail2Ban*, CrowdSec*,
// Threat) apply when Route.ThreatOverride is on. The fields mean the same as the host's.
type RouteAccess struct {
	ForwardAuthID    *int64        `json:"forward_auth_id"`
	AuthBypassPaths  string        `json:"auth_bypass_paths"`
	BasicAuthGroupID *int64        `json:"basic_auth_group_id"`
	SecurityPolicyID *int64        `json:"security_policy_id"`
	LANOnly          bool          `json:"lan_only"`
	IPMatchType      string        `json:"ip_match_type"`
	IPMatchNot       bool          `json:"ip_match_not"`
	IPMatchValues    string        `json:"ip_match_values"`
	GeoIPMode        string        `json:"geoip_mode"`
	GeoIPCountries   string        `json:"geoip_countries"`
	Fail2BanEnabled  bool          `json:"fail2ban_enabled"`
	Fail2BanFile     string        `json:"fail2ban_file"`
	CrowdSecEnabled  bool          `json:"crowdsec_enabled"`
	Threat           HostThreat    `json:"threat"`
	AccessListID     *int64        `json:"access_list_id"`
	RateLimit        HostRateLimit `json:"rate_limit"`
}

// AccessOf copies a host's access control settings.
func AccessOf(h *Host) RouteAccess {
	return RouteAccess{
		ForwardAuthID: h.ForwardAuthID, AuthBypassPaths: h.AuthBypassPaths, BasicAuthGroupID: h.BasicAuthGroupID,
		SecurityPolicyID: h.SecurityPolicyID, LANOnly: h.LANOnly, IPMatchType: h.IPMatchType, IPMatchNot: h.IPMatchNot,
		IPMatchValues: h.IPMatchValues, GeoIPMode: h.GeoIPMode, GeoIPCountries: h.GeoIPCountries,
		Fail2BanEnabled: h.Fail2BanEnabled, Fail2BanFile: h.Fail2BanFile, CrowdSecEnabled: h.CrowdSecEnabled,
		Threat: h.Threat, AccessListID: h.AccessListID, RateLimit: h.RateLimit,
	}
}

// WithAccess returns a copy of the host with a route's access control in place of its own.
func (h Host) WithAccess(a RouteAccess) Host {
	h.ForwardAuthID, h.AuthBypassPaths, h.BasicAuthGroupID = a.ForwardAuthID, a.AuthBypassPaths, a.BasicAuthGroupID
	h.SecurityPolicyID, h.LANOnly, h.IPMatchType, h.IPMatchNot = a.SecurityPolicyID, a.LANOnly, a.IPMatchType, a.IPMatchNot
	h.IPMatchValues, h.GeoIPMode, h.GeoIPCountries = a.IPMatchValues, a.GeoIPMode, a.GeoIPCountries
	h.Fail2BanEnabled, h.Fail2BanFile, h.CrowdSecEnabled = a.Fail2BanEnabled, a.Fail2BanFile, a.CrowdSecEnabled
	h.Threat, h.AccessListID, h.RateLimit = a.Threat, a.AccessListID, a.RateLimit
	return h
}

// Overrides reports whether the route has its own access control or threat blocking in effect.
func (r *Route) Overrides() bool {
	return (r.AccessOverride || r.ThreatOverride) && !r.Disabled && r.Type != "l4"
}

// OwnAccess reports whether the route has its own access control (not only its own
// threat blocking) in effect.
func (r *Route) OwnAccess() bool {
	return r.AccessOverride && r.Overrides()
}

// EffectiveAccess is what the route runs with: its own access control or the host's,
// and its own threat blocking or the host's.
func (r *Route) EffectiveAccess(h *Host) RouteAccess {
	host := AccessOf(h)
	a, t := host, host
	if r.AccessOverride {
		a = r.Access
	}
	if r.ThreatOverride {
		t = r.Access
	}
	a.GeoIPMode, a.GeoIPCountries = t.GeoIPMode, t.GeoIPCountries
	a.Fail2BanEnabled, a.Fail2BanFile, a.CrowdSecEnabled, a.Threat = t.Fail2BanEnabled, t.Fail2BanFile, t.CrowdSecEnabled, t.Threat
	return a
}

// UnmarshalJSON keeps older exports working: a route with its own access control and
// no threat_override key had its own threat blocking too.
func (r *Route) UnmarshalJSON(b []byte) error {
	type plain Route
	aux := struct {
		*plain
		Access *bool `json:"access_override"`
		Threat *bool `json:"threat_override"`
	}{plain: (*plain)(r)}
	if err := json.Unmarshal(b, &aux); err != nil {
		return err
	}
	if aux.Access != nil {
		r.AccessOverride = *aux.Access
	}
	switch {
	case aux.Threat != nil:
		r.ThreatOverride = *aux.Threat
	case aux.Access != nil:
		r.ThreatOverride = r.AccessOverride
	}
	return nil
}
