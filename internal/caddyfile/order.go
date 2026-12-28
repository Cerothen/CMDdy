package caddyfile

import (
	"sort"

	"github.com/Cerothen/CMDdy/internal/models"
)

// Blocking checks a host (or a route with its own access control) runs before any handler.
const (
	CheckFail2Ban  = "fail2ban"
	CheckCrowdSec  = "crowdsec"
	CheckGeoIP     = "geoip"
	CheckLAN       = "lan"
	CheckIP        = "ip"
	CheckACL       = "acl"
	CheckAppSec    = "appsec"
	CheckWAF       = "waf"
	CheckRateLimit = "ratelimit"
)

// Block tiers: checks run from the most restrictive response to the least, so a client
// one rule drops (abort) is never answered by a softer rule (403/404) first, and a client
// that is blocked outright is never just rate limited (429).
const (
	tierAbort = iota // connection closed
	tierDeny         // 403 / 404
	tierLimit        // 429
)

// blockTier is the tier of a check whose deny response is action ("abort", "403", "404").
func blockTier(action string) int {
	if action == "abort" {
		return tierAbort
	}
	return tierDeny
}

// check is a blocking check and its tier.
type check struct {
	name string
	tier int
}

// CheckOrder lists the blocking checks in the order they run for acc: by tier (abort,
// then 403/404, then 429), and within a tier the cheap address checks before the
// firewall, which inspects the whole request. Checks that are off still appear; their
// writers emit nothing. The access list appears only when acc links one.
func (g *Generator) CheckOrder(acc *models.Host) []string {
	checks := g.checkTiers(acc)
	out := make([]string, len(checks))
	for i, c := range checks {
		out[i] = c.name
	}
	return out
}

// AbortChecks lists the checks of acc that close the connection, in CheckOrder.
func (g *Generator) AbortChecks(acc *models.Host) []string {
	var out []string
	for _, c := range g.checkTiers(acc) {
		if c.tier == tierAbort {
			out = append(out, c.name)
		}
	}
	return out
}

func (g *Generator) checkTiers(acc *models.Host) []check {
	gs, ts := g.threatSettings()
	cs := "403"
	if crowdSecAbort(gs) {
		cs = "abort"
	}
	checks := []check{
		{CheckFail2Ban, blockTier(models.BlockResponse(ts.Fail2BanResponse, "abort"))},
		{CheckCrowdSec, blockTier(cs)},
		{CheckGeoIP, blockTier(models.BlockResponse(ts.GeoIPResponse, "403"))},
		{CheckLAN, tierDeny},
		{CheckIP, tierDeny},
	}
	if acc.AccessListID != nil {
		tier := tierDeny // a missing list denies everyone with 403
		if al, err := g.db.GetAccessList(*acc.AccessListID); err == nil {
			tier = blockTier(al.DenyAction)
		}
		checks = append(checks, check{CheckACL, tier})
	}
	// AppSec sends the request to CrowdSec, so it runs after every address check, also when
	// its blocks close the connection.
	checks = append(checks, check{CheckAppSec, tierDeny}, check{CheckWAF, tierDeny}, check{CheckRateLimit, tierLimit})
	sort.SliceStable(checks, func(i, j int) bool { return checks[i].tier < checks[j].tier })
	return checks
}
