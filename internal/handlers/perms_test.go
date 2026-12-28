package handlers

import (
	"path/filepath"
	"testing"

	"github.com/Cerothen/CMDdy/internal/auth"
	"github.com/Cerothen/CMDdy/internal/database"
	"github.com/Cerothen/CMDdy/internal/models"
)

func TestFeatureFor(t *testing.T) {
	cases := map[string]string{
		"/api/me":                   "",
		"/api/caddy/logs":           "logs",
		"/api/caddy/binaries":       "build",
		"/api/caddy/process":        "dashboard",
		"/api/caddy/reload":         "caddy",
		"/api/hosts/3":              "hosts",
		"/api/routes/1":             "hosts",
		"/api/basic-auth/2":         "access",
		"/api/access-lists":         "access",
		"/api/ratelimit":            "access",
		"/api/security":             "access",
		"/api/requests/search":      "requests",
		"/api/requests/countries":   "requests",
		"/api/requests/provinces":   "requests",
		"/api/geoip/status":         "settings",
		"/api/geoip/provinces":      "",
		"/api/settings":             "settings",
		"/api/threat/unban":         "threats",
		"/api/audit":                "audit",
		"/api/tls/wildcards":        "tls",
		"/api/plugins/capabilities": "",
	}
	for p, want := range cases {
		if got := featureFor(p); got != want {
			t.Errorf("featureFor(%q) = %q, want %q", p, got, want)
		}
	}
}

func TestEffectivePermissions(t *testing.T) {
	db, err := database.New(filepath.Join(t.TempDir(), "cc.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	a := auth.New(db, "", "")
	uid, err := db.CreateUser("val", "x", "viewer")
	if err != nil {
		t.Fatal(err)
	}
	sess := &models.Session{UserID: uid, Username: "val", Role: "viewer"}

	// Viewer defaults: view everything, no explicit edit.
	e := a.Effective(sess)
	if e.Features["settings"] != "view" || e.Explicit["settings"] || e.Flags[models.FlagUnban] {
		t.Fatalf("viewer defaults: %+v", e)
	}
	if a.Can(sess, "settings", "edit") {
		t.Fatal("viewer should not edit settings")
	}

	// Two groups: the highest level wins, flags and tags add up.
	g1 := &models.UserGroup{Name: "ops", Features: map[string]string{"threats": "view", "logs": "none"}, Flags: []string{models.FlagUnban}, Members: []int64{uid},
		Tags: []models.TagGrant{{Tag: "media", Permission: "edit", Sections: []string{"general", "org"}}}}
	g2 := &models.UserGroup{Name: "net", Features: map[string]string{"threats": "edit"}, Members: []int64{uid}}
	if err := db.SaveGroup(g1); err != nil {
		t.Fatal(err)
	}
	if err := db.SaveGroup(g2); err != nil {
		t.Fatal(err)
	}
	e = a.Effective(sess)
	if e.Features["threats"] != "edit" || e.Features["logs"] != "none" || !e.Flags[models.FlagUnban] || len(e.Groups) != 2 {
		t.Fatalf("group merge: %+v", e)
	}
	if !e.Explicit["threats"] {
		t.Fatal("group level should count as explicit")
	}

	// The user's own setting overrides groups.
	ua := db.GetUserAccess(uid)
	ua.Features["threats"] = "view"
	ua.Flags = []string{models.FlagBasicAuthInline}
	if err := db.SaveUserAccess(uid, ua); err != nil {
		t.Fatal(err)
	}
	e = a.Effective(sess)
	if e.Features["threats"] != "view" || !e.Flags[models.FlagBasicAuthInline] || !e.Flags[models.FlagUnban] {
		t.Fatalf("user override: %+v", e)
	}

	// Host sections from the group's tag grant.
	secs := a.HostSections(sess, "media")
	if len(secs) != 2 || secs[0] != "general" || secs[1] != "org" {
		t.Fatalf("sections: %v", secs)
	}
	if !a.CanEditHostSection(sess, "media", "org") || a.CanEditHostSection(sess, "media", "access") {
		t.Fatal("section checks")
	}
	if a.HostSections(sess, "other") != nil {
		t.Fatal("no edit on an ungranted tag")
	}

	// A direct grant with no sections gives the whole host.
	if err := db.SetUserPermissions(uid, []models.UserPermission{{Tag: "media", Permission: "edit"}}); err != nil {
		t.Fatal(err)
	}
	if secs := a.HostSections(sess, "media"); secs == nil || len(secs) != 0 {
		t.Fatalf("full grant: %v", secs)
	}
}

func TestLimitHostUpdate(t *testing.T) {
	old := models.Host{Name: "a", DestHost: "10.0.0.1", Notes: "n", LANOnly: false, TLSMode: "global"}
	upd := old
	upd.Name = "b"
	upd.Notes = "changed"
	upd.LANOnly = true
	upd.TLSMode = "internal"
	refused := limitHostUpdate(&old, &upd, []string{"general", "org"})
	if upd.Name != "b" || upd.Notes != "changed" {
		t.Fatalf("allowed fields lost: %+v", upd)
	}
	if upd.LANOnly || upd.TLSMode != "global" {
		t.Fatalf("refused fields kept: %+v", upd)
	}
	if len(refused) != 2 || refused[0] != "tls" || refused[1] != "access" {
		t.Fatalf("refused = %v", refused)
	}
	// Empty list = everything allowed.
	u2 := old
	u2.LANOnly = true
	if r := limitHostUpdate(&old, &u2, nil); r != nil || !u2.LANOnly {
		t.Fatal("unlimited update changed")
	}
}
