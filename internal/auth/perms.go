package auth

import (
	"strings"

	"github.com/Cerothen/CMDdy/internal/models"
)

// Effective works out what a session may do: its role's defaults, raised or lowered by
// the user's groups (the highest group level wins) and then by the user's own settings.
func (s *AuthService) Effective(sess *models.Session) models.Effective {
	e := models.Effective{Features: map[string]string{}, Flags: map[string]bool{}, Tags: []models.TagGrant{}, Groups: []string{}, Explicit: map[string]bool{}}
	if sess == nil {
		for _, f := range models.Features {
			e.Features[f] = "none"
		}
		return e
	}
	e.Role = sess.Role
	if sess.Role == "admin" || sess.UserID == 0 {
		for _, f := range models.Features {
			e.Features[f] = "edit"
		}
		e.Flags[models.FlagUnban] = true
		e.Flags[models.FlagBasicAuthInline] = true
		return e
	}
	ua := s.db.GetUserAccess(sess.UserID)
	groupLevel := map[string]string{}
	if len(ua.Groups) > 0 {
		if groups, err := s.db.ListGroups(); err == nil {
			for _, g := range groups {
				member := false
				for _, id := range ua.Groups {
					if id == g.ID {
						member = true
					}
				}
				if !member {
					continue
				}
				e.Groups = append(e.Groups, g.Name)
				for f, lv := range g.Features {
					if cur, ok := groupLevel[f]; ok {
						groupLevel[f] = models.MaxLevel(cur, lv)
					} else {
						groupLevel[f] = lv
					}
				}
				for _, fl := range g.Flags {
					e.Flags[fl] = true
				}
				e.Tags = append(e.Tags, g.Tags...)
			}
		}
	}
	for _, f := range models.Features {
		lv := models.RoleDefault(sess.Role, f)
		if g, ok := groupLevel[f]; ok {
			lv = g
			e.Explicit[f] = true
		}
		if u, ok := ua.Features[f]; ok {
			lv = u
			e.Explicit[f] = true
		}
		e.Features[f] = lv
	}
	for _, fl := range ua.Flags {
		e.Flags[fl] = true
	}
	if perms, err := s.db.GetUserPermissions(sess.UserID); err == nil {
		for _, p := range perms {
			e.Tags = append(e.Tags, models.TagGrant{Tag: p.Tag, Permission: p.Permission, Sections: p.Sections})
		}
	}
	return e
}

// Can reports whether the session has at least level on a feature.
func (s *AuthService) Can(sess *models.Session, feature, level string) bool {
	if sess == nil {
		return false
	}
	if !sess.TokenAllows(feature, level) {
		return false
	}
	if sess.Role == "admin" || feature == "" {
		return true
	}
	return models.LevelAtLeast(s.Effective(sess).Features[feature], level)
}

// HasFlag reports a special permission.
func (s *AuthService) HasFlag(sess *models.Session, flag string) bool {
	if sess == nil {
		return false
	}
	if sess.Token() {
		// A token only gets a special permission with edit scope on its area.
		switch flag {
		case models.FlagUnban:
			if !sess.TokenAllows("threats", "edit") {
				return false
			}
		case models.FlagBasicAuthInline:
			if !sess.TokenAllows("access", "edit") {
				return false
			}
		default:
			return false
		}
	}
	if sess.Role == "admin" {
		return true
	}
	return s.Effective(sess).Flags[flag]
}

// HostSections returns the sections of a host the session may edit (nil = none, empty = all).
func (s *AuthService) HostSections(sess *models.Session, securityTag string) []string {
	if sess == nil {
		return nil
	}
	if sess.Role == "admin" {
		return []string{}
	}
	if !s.CanEditHost(sess, securityTag) {
		return nil
	}
	e := s.Effective(sess)
	tags := models.SplitTags(securityTag)
	matches := func(g models.TagGrant) bool {
		if g.Permission != "edit" {
			return false
		}
		if g.Tag == "*" {
			return true
		}
		if len(tags) == 0 {
			return strings.EqualFold(g.Tag, "untagged")
		}
		for _, t := range tags {
			if strings.EqualFold(g.Tag, t) {
				return true
			}
		}
		return false
	}
	set := map[string]bool{}
	found := false
	for _, g := range e.Tags {
		if !matches(g) {
			continue
		}
		found = true
		if len(g.Sections) == 0 {
			return []string{}
		}
		for _, sec := range g.Sections {
			set[sec] = true
		}
	}
	if !found {
		// Editors without tag permissions edit untagged hosts fully.
		return []string{}
	}
	out := []string{}
	for _, sec := range models.HostSections {
		if set[sec] {
			out = append(out, sec)
		}
	}
	return out
}

// CanEditHostSection reports whether one section of a host may be edited.
func (s *AuthService) CanEditHostSection(sess *models.Session, securityTag, section string) bool {
	secs := s.HostSections(sess, securityTag)
	if secs == nil {
		return false
	}
	if len(secs) == 0 {
		return true
	}
	for _, x := range secs {
		if x == section {
			return true
		}
	}
	return false
}
