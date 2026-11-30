package models

import "strings"

// Features are the areas of the app a permission can cover.
var Features = []string{"dashboard", "hosts", "access", "threats", "tls", "certs", "settings", "build", "logs", "requests", "audit", "caddy"}

// HostSections are the parts of a host that can be edited separately.
var HostSections = []string{"general", "routes", "tls", "l4", "access", "health", "org"}

// Special permission flags.
const (
	FlagUnban           = "unban"             // remove fail2ban / CrowdSec bans only
	FlagBasicAuthInline = "basic_auth_inline" // edit users of inline basic auth groups only
)

// Levels, from least to most.
var levelRank = map[string]int{"none": 0, "view": 1, "edit": 2}

// MaxLevel returns the higher of two levels.
func MaxLevel(a, b string) string {
	if levelRank[b] > levelRank[a] {
		return b
	}
	return a
}

// LevelAtLeast reports whether have grants need.
func LevelAtLeast(have, need string) bool { return levelRank[have] >= levelRank[need] }

// UserAccess holds a user's feature levels, special flags and groups.
type UserAccess struct {
	Features map[string]string `json:"features"` // feature -> none|view|edit; missing = from groups / role
	Flags    []string          `json:"flags"`
	Groups   []int64           `json:"groups"`
}

// TagGrant is a host tag permission, optionally limited to some host sections.
type TagGrant struct {
	Tag        string   `json:"tag"`
	Permission string   `json:"permission"` // view or edit
	Sections   []string `json:"sections"`   // edit only these sections; empty = all
}

// UserGroup gives its members feature levels, flags and host tag permissions.
type UserGroup struct {
	ID          int64             `json:"id"`
	Name        string            `json:"name"`
	Description string            `json:"description"`
	Features    map[string]string `json:"features"`
	Flags       []string          `json:"flags"`
	Tags        []TagGrant        `json:"tags"`
	Members     []int64           `json:"members"`
}

// Effective is what a signed-in user may do, after their role, groups and own settings.
type Effective struct {
	Role     string            `json:"role"`
	Features map[string]string `json:"features"`
	Flags    map[string]bool   `json:"flags"`
	Tags     []TagGrant        `json:"tags"`
	Groups   []string          `json:"groups"`
	// Explicit lists features set by the user or a group (not just the role default).
	Explicit map[string]bool `json:"explicit"`
}

// RoleDefault is the level a role has for a feature when nothing else says otherwise.
// Hosts and Caddy apply stay "edit" for viewers: host tag permissions decide those.
func RoleDefault(role, feature string) string {
	switch role {
	case "admin", "editor":
		return "edit"
	}
	if feature == "hosts" || feature == "caddy" {
		return "edit"
	}
	return "view"
}

// NormalizeFeatures keeps known features with valid levels.
func NormalizeFeatures(in map[string]string) map[string]string {
	out := map[string]string{}
	for _, f := range Features {
		if v, ok := in[f]; ok {
			v = strings.ToLower(strings.TrimSpace(v))
			if _, ok := levelRank[v]; ok {
				out[f] = v
			}
		}
	}
	return out
}

// NormalizeFlags keeps known flags.
func NormalizeFlags(in []string) []string {
	out := []string{}
	seen := map[string]bool{}
	for _, f := range in {
		if (f == FlagUnban || f == FlagBasicAuthInline) && !seen[f] {
			seen[f] = true
			out = append(out, f)
		}
	}
	return out
}

// NormalizeSections keeps known host sections ("all" or empty = no limit).
func NormalizeSections(in []string) []string {
	out := []string{}
	for _, s := range in {
		s = strings.ToLower(strings.TrimSpace(s))
		for _, k := range HostSections {
			if s == k {
				out = append(out, s)
			}
		}
	}
	if len(out) == len(HostSections) {
		return []string{}
	}
	return out
}
