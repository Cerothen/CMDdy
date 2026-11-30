package models

// RouteAccess is the access control a route uses instead of its host's when
// Route.AccessOverride is on. The fields mean the same as the host's.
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

// Overrides reports whether the route has its own access control in effect.
func (r *Route) Overrides() bool {
	return r.AccessOverride && !r.Disabled && r.Type != "l4"
}
