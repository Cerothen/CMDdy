package handlers

import (
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/Cerothen/CMDdy/internal/caddy"
	"github.com/Cerothen/CMDdy/internal/caddyfile"
	"github.com/Cerothen/CMDdy/internal/logfile"
	"github.com/Cerothen/CMDdy/internal/middleware"
	"github.com/Cerothen/CMDdy/internal/models"
	"github.com/Cerothen/CMDdy/internal/plugins"
	"golang.org/x/crypto/bcrypt"
)

const bcryptCost = 12

var basicAuthUserRe = regexp.MustCompile(`^[^\s:{}"#]+$`)

// ========== Basic Auth Groups ==========

// basicAuthGroupView hides password hashes from API responses.
type basicAuthGroupView struct {
	models.BasicAuthGroup
	FileExists bool `json:"file_exists"`
	FileUsers  int  `json:"file_users"`
	UsedBy     int  `json:"used_by"`
}

func (h *Handler) groupView(g models.BasicAuthGroup, usage map[int64]int) basicAuthGroupView {
	v := basicAuthGroupView{BasicAuthGroup: g, UsedBy: usage[g.ID]}
	users := make([]models.BasicAuthUser, 0, len(g.Users))
	for _, u := range g.Users {
		users = append(users, models.BasicAuthUser{Username: u.Username, PasswordHash: maskHash(u.PasswordHash)})
	}
	v.Users = users
	if g.SourceType == "file" {
		if p := h.generator.BasicAuthFilePath(g.FileName); p != "" {
			if data, err := os.ReadFile(p); err == nil {
				v.FileExists = true
				v.FileUsers = len(parseBasicAuthFile(string(data)))
			}
		}
	}
	return v
}

func maskHash(hash string) string {
	if hash == "" {
		return ""
	}
	return "(set)"
}

type basicAuthLine struct{ user, hash string }

func parseBasicAuthFile(s string) []basicAuthLine {
	var out []basicAuthLine
	for _, l := range strings.Split(strings.ReplaceAll(s, "\r\n", "\n"), "\n") {
		l = strings.TrimSpace(l)
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		f := strings.Fields(l)
		if len(f) >= 2 {
			out = append(out, basicAuthLine{f[0], f[1]})
		}
	}
	return out
}

func (h *Handler) groupUsage() map[int64]int {
	usage := map[int64]int{}
	if hosts, err := h.db.ListHosts(); err == nil {
		for _, host := range hosts {
			if host.BasicAuthGroupID != nil {
				usage[*host.BasicAuthGroupID]++
			}
		}
	}
	return usage
}

func (h *Handler) handleListBasicAuthGroups(w http.ResponseWriter, r *http.Request) {
	groups, err := h.db.ListBasicAuthGroups()
	if err != nil {
		middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
		return
	}
	usage := h.groupUsage()
	out := make([]basicAuthGroupView, 0, len(groups))
	for _, g := range groups {
		out = append(out, h.groupView(g, usage))
	}
	middleware.JSONResponse(w, http.StatusOK, out)
}

// prepareGroup validates the request and hashes new passwords. Existing hashes are kept
// for users submitted without a new password.
func (h *Handler) prepareGroup(g *models.BasicAuthGroup, existing *models.BasicAuthGroup) error {
	g.Name = strings.TrimSpace(g.Name)
	if g.Name == "" {
		return fmt.Errorf("group name is required")
	}
	if g.SourceType != "file" {
		g.SourceType = "inline"
		g.FileName = ""
	}
	if g.SourceType == "file" {
		name := filepath.Base(strings.TrimSpace(g.FileName))
		if name == "" || name == "." {
			return fmt.Errorf("file name is required for file-based groups")
		}
		if !strings.HasSuffix(strings.ToLower(name), ".basicauth") {
			name += ".basicauth"
		}
		g.FileName = name
		g.Users = nil
		return nil
	}
	old := map[string]string{}
	if existing != nil {
		for _, u := range existing.Users {
			old[u.Username] = u.PasswordHash
		}
	}
	seen := map[string]bool{}
	var users []models.BasicAuthUser
	for _, u := range g.Users {
		u.Username = strings.TrimSpace(u.Username)
		if u.Username == "" {
			continue
		}
		if !basicAuthUserRe.MatchString(u.Username) {
			return fmt.Errorf("invalid username %q (no spaces, quotes, braces or #)", u.Username)
		}
		if seen[u.Username] {
			return fmt.Errorf("duplicate username %q", u.Username)
		}
		seen[u.Username] = true
		switch {
		case u.Password != "":
			hash, err := bcrypt.GenerateFromPassword([]byte(u.Password), bcryptCost)
			if err != nil {
				return err
			}
			u.PasswordHash = string(hash)
		case old[u.Username] != "":
			u.PasswordHash = old[u.Username]
		default:
			return fmt.Errorf("password required for new user %q", u.Username)
		}
		u.Password = ""
		users = append(users, u)
	}
	g.Users = users
	return nil
}

func (h *Handler) writeGroupFile(g *models.BasicAuthGroup) error {
	if g.SourceType != "file" || g.FileContent == "" {
		return nil
	}
	return h.writeBasicAuthFile(g.FileName, g.FileContent)
}

func (h *Handler) handleCreateBasicAuthGroup(w http.ResponseWriter, r *http.Request) {
	var g models.BasicAuthGroup
	if err := decodeJSON(r, &g); err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if err := h.prepareGroup(&g, nil); err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := h.writeGroupFile(&g); err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, err.Error())
		return
	}
	id, err := h.db.CreateBasicAuthGroup(&g)
	if err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, err.Error())
		return
	}
	g.ID = id
	h.auditLog(r, "basic_auth_group_create", fmt.Sprintf("Created basic auth group %s (%s)", g.Name, g.SourceType))
	middleware.JSONResponse(w, http.StatusCreated, h.groupView(g, nil))
}

func (h *Handler) handleUpdateBasicAuthGroup(w http.ResponseWriter, r *http.Request) {
	id, err := h.parseID(r)
	if err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, "invalid id")
		return
	}
	existing, err := h.db.GetBasicAuthGroup(id)
	if err != nil {
		middleware.ErrorResponse(w, http.StatusNotFound, "group not found")
		return
	}
	var g models.BasicAuthGroup
	if err := decodeJSON(r, &g); err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, "invalid request body")
		return
	}
	g.ID = id
	if !h.auth.Can(h.session(r), "access", "edit") {
		// Inline basic auth permission: only the users of an inline group may change.
		if existing.SourceType != "inline" {
			middleware.ErrorResponse(w, http.StatusForbidden, "you can only change the users of inline basic auth groups")
			return
		}
		users := g.Users
		g = *existing
		g.Users = users
	}
	if err := h.prepareGroup(&g, existing); err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := h.writeGroupFile(&g); err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := h.db.UpdateBasicAuthGroup(&g); err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, err.Error())
		return
	}
	h.auditLog(r, "basic_auth_group_update", fmt.Sprintf("Updated basic auth group %s", g.Name))
	middleware.JSONResponse(w, http.StatusOK, h.groupView(g, h.groupUsage()))
}

func (h *Handler) handleDeleteBasicAuthGroup(w http.ResponseWriter, r *http.Request) {
	id, err := h.parseID(r)
	if err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, "invalid id")
		return
	}
	if err := h.db.DeleteBasicAuthGroup(id); err != nil {
		middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
		return
	}
	h.auditLog(r, "basic_auth_group_delete", fmt.Sprintf("Deleted basic auth group %d (the .basicauth file, if any, was left in place)", id))
	middleware.JSONResponse(w, http.StatusOK, map[string]string{"status": "deleted"})
}

func (h *Handler) handleListBasicAuthFiles(w http.ResponseWriter, r *http.Request) {
	matches, _ := filepath.Glob(filepath.Join(h.dataDir, "*.basicauth"))
	type fileInfo struct {
		Name  string `json:"name"`
		Users int    `json:"users"`
		Size  int64  `json:"size"`
	}
	out := []fileInfo{}
	for _, m := range matches {
		st, err := os.Stat(m)
		if err != nil || st.IsDir() {
			continue
		}
		data, _ := os.ReadFile(m)
		out = append(out, fileInfo{Name: filepath.Base(m), Users: len(parseBasicAuthFile(string(data))), Size: st.Size()})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	middleware.JSONResponse(w, http.StatusOK, out)
}

func (h *Handler) handleReadBasicAuthFile(w http.ResponseWriter, r *http.Request) {
	p := h.generator.BasicAuthFilePath(r.PathValue("name"))
	if p == "" {
		middleware.ErrorResponse(w, http.StatusBadRequest, "invalid file name")
		return
	}
	data, err := os.ReadFile(p)
	if err != nil {
		middleware.JSONResponse(w, http.StatusOK, map[string]interface{}{"name": filepath.Base(p), "exists": false, "content": ""})
		return
	}
	middleware.JSONResponse(w, http.StatusOK, map[string]interface{}{"name": filepath.Base(p), "exists": true, "content": string(data)})
}

// writeBasicAuthFile validates and writes a .basicauth file. Lines with a plaintext password
// ("user password" where the second field is not a bcrypt hash) are hashed automatically.
func (h *Handler) writeBasicAuthFile(name, content string) error {
	p := h.generator.BasicAuthFilePath(name)
	if p == "" {
		return fmt.Errorf("invalid file name")
	}
	var out []string
	for i, l := range strings.Split(strings.ReplaceAll(content, "\r\n", "\n"), "\n") {
		t := strings.TrimSpace(l)
		if t == "" || strings.HasPrefix(t, "#") {
			out = append(out, t)
			continue
		}
		f := strings.Fields(t)
		if len(f) != 2 || !basicAuthUserRe.MatchString(f[0]) {
			return fmt.Errorf("line %d: expected \"username password-or-bcrypt-hash\"", i+1)
		}
		hash := f[1]
		if !strings.HasPrefix(hash, "$2") {
			b, err := bcrypt.GenerateFromPassword([]byte(hash), bcryptCost)
			if err != nil {
				return err
			}
			hash = string(b)
		}
		if !caddyfile.IsBcryptHash(hash) {
			return fmt.Errorf("line %d: the password looks like a bcrypt hash but is not a valid one", i+1)
		}
		out = append(out, f[0]+" "+hash)
	}
	text := strings.TrimRight(strings.Join(out, "\n"), "\n") + "\n"
	if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
		return err
	}
	_ = h.db.MarkAllHostsPending()
	return nil
}

func (h *Handler) handleWriteBasicAuthFile(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Content string `json:"content"`
	}
	if err := decodeJSON(r, &req); err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, "invalid request body")
		return
	}
	name := r.PathValue("name")
	if err := h.writeBasicAuthFile(name, req.Content); err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, err.Error())
		return
	}
	h.auditLog(r, "basic_auth_file_write", fmt.Sprintf("Updated basic auth file %s", filepath.Base(name)))
	middleware.JSONResponse(w, http.StatusOK, map[string]string{"status": "saved"})
}

func (h *Handler) handleHashPassword(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := decodeJSON(r, &req); err != nil || req.Password == "" {
		middleware.ErrorResponse(w, http.StatusBadRequest, "password required")
		return
	}
	b, err := bcrypt.GenerateFromPassword([]byte(req.Password), bcryptCost)
	if err != nil {
		middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
		return
	}
	line := string(b)
	if req.Username != "" {
		line = strings.TrimSpace(req.Username) + " " + line
	}
	middleware.JSONResponse(w, http.StatusOK, map[string]string{"hash": string(b), "line": line})
}

// ========== Global Settings ==========

func (h *Handler) handleGetSettings(w http.ResponseWriter, r *http.Request) {
	gs, err := h.db.GetGlobalSettings()
	if err != nil {
		middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
		return
	}
	middleware.JSONResponse(w, http.StatusOK, h.shownSettings(gs))
}

// secretMask stands in for a stored secret in API responses; saving it back keeps the secret.
const secretMask = "********"

func maskSettings(gs *models.GlobalSettings) *models.GlobalSettings {
	if gs == nil {
		return gs
	}
	out := *gs
	if out.CrowdSecAPIKey != "" {
		out.CrowdSecAPIKey = secretMask
	}
	out.Threat = maskThreat(out.Threat)
	return &out
}

// shownSettings are the settings as the API returns them: secrets masked, and the format
// CMDdy's log really uses.
func (h *Handler) shownSettings(gs *models.GlobalSettings) *models.GlobalSettings {
	out := maskSettings(gs)
	if out != nil {
		out.CMDdyLog = h.appLog.Effective(out.CMDdyLog)
	}
	return out
}

func (h *Handler) handleSaveSettings(w http.ResponseWriter, r *http.Request) {
	prev, err := h.db.GetGlobalSettings()
	if err != nil {
		prev = &models.GlobalSettings{}
	}
	gs := *prev
	if err := decodeJSON(r, &gs); err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, "invalid request body")
		return
	}
	switch gs.UnknownHostAction {
	case "", "none":
		gs.UnknownHostAction = "none"
	case "404", "444", "html", "page":
	case "redirect":
		u := strings.TrimSpace(gs.UnknownHostRedirectURL)
		if !strings.HasPrefix(u, "http://") && !strings.HasPrefix(u, "https://") {
			middleware.ErrorResponse(w, http.StatusBadRequest, "redirect destination must be an http:// or https:// URL")
			return
		}
		gs.UnknownHostRedirectURL = u
	default:
		middleware.ErrorResponse(w, http.StatusBadRequest, "invalid unknown_host_action")
		return
	}
	if gs.CrowdSecAPIKey == secretMask {
		gs.CrowdSecAPIKey = prev.CrowdSecAPIKey
	}
	gs.CrowdSecAPIKey = strings.TrimSpace(gs.CrowdSecAPIKey)
	gs.CrowdSecAPIURL = strings.TrimSpace(gs.CrowdSecAPIURL)
	if gs.CrowdSecAPIURL != "" && !strings.HasPrefix(gs.CrowdSecAPIURL, "http://") && !strings.HasPrefix(gs.CrowdSecAPIURL, "https://") {
		middleware.ErrorResponse(w, http.StatusBadRequest, "CrowdSec API URL must start with http:// or https://")
		return
	}
	gs.CrowdSecTickerInterval = strings.TrimSpace(gs.CrowdSecTickerInterval)
	if gs.CrowdSecTickerInterval != "" {
		if d, err := time.ParseDuration(gs.CrowdSecTickerInterval); err != nil || d <= 0 {
			middleware.ErrorResponse(w, http.StatusBadRequest, "CrowdSec ticker interval must be a duration such as 15s or 1m")
			return
		}
	}
	gs.Fail2BanFile = strings.TrimSpace(gs.Fail2BanFile)
	gs.StorageDir = strings.TrimSpace(gs.StorageDir)
	if gs.AppSecURL = strings.TrimSpace(gs.AppSecURL); gs.AppSecURL != "" {
		if u, err := url.Parse(gs.AppSecURL); err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			middleware.ErrorResponse(w, http.StatusBadRequest, "the AppSec URL must be an http:// or https:// address such as http://127.0.0.1:7422")
			return
		}
	}
	gs.GeoIPDBPath = strings.TrimSpace(gs.GeoIPDBPath)
	switch m := strings.ToLower(strings.TrimSpace(gs.GeoIPMode)); m {
	case "", "none":
		gs.GeoIPMode = ""
	case "whitelist", "allow":
		gs.GeoIPMode = "whitelist"
	case "blacklist", "deny":
		gs.GeoIPMode = "blacklist"
	default:
		middleware.ErrorResponse(w, http.StatusBadRequest, "unknown GeoIP mode: use none, whitelist or blacklist")
		return
	}
	gs.GeoIPCountries = strings.Join(models.SplitList(strings.ToUpper(gs.GeoIPCountries)), ",")
	if err := models.CheckGeoPlaces(gs.GeoIPCountries); err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, err.Error())
		return
	}
	for _, f := range []struct{ name, v string }{{"Redirect URL", gs.UnknownHostRedirectURL}, {"CrowdSec API URL", gs.CrowdSecAPIURL},
		{"CrowdSec API key", gs.CrowdSecAPIKey}, {"CrowdSec ticker interval", gs.CrowdSecTickerInterval}, {"AppSec URL", gs.AppSecURL}} {
		if err := singleToken(f.name, f.v); err != nil {
			middleware.ErrorResponse(w, http.StatusBadRequest, err.Error())
			return
		}
	}
	for _, f := range []struct{ name, v string }{{"fail2ban file", gs.Fail2BanFile}, {"Storage folder", gs.StorageDir}, {"GeoIP database", gs.GeoIPDBPath}} {
		if err := singleLine(f.name, f.v); err != nil {
			middleware.ErrorResponse(w, http.StatusBadRequest, err.Error())
			return
		}
	}
	// Both reach Caddy as text it fills placeholders into, so {file.*} could read a key.
	if err := h.checkCode(gs.UnknownHostRedirectURL, gs.UnknownHostHTML); err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, err.Error())
		return
	}
	tp, err := validTrustedProxies(gs.TrustedProxies)
	if err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, err.Error())
		return
	}
	gs.TrustedProxies = tp
	if gs.RestartMaxAttempts < 0 || gs.RestartMaxAttempts > 100 {
		middleware.ErrorResponse(w, http.StatusBadRequest, "restart attempts must be between 0 (unlimited) and 100")
		return
	}
	if gs.RestartDelaySeconds < 1 || gs.RestartDelaySeconds > 600 {
		middleware.ErrorResponse(w, http.StatusBadRequest, "restart delay must be between 1 and 600 seconds")
		return
	}
	gs.CMDdyLog = h.appLog.Effective(gs.CMDdyLog)
	for _, f := range []string{gs.CaddyAppLog, gs.CaddyAccessLog, gs.CMDdyLog} {
		if !logfile.ValidFormat(f) {
			middleware.ErrorResponse(w, http.StatusBadRequest, "log files must be off, standard or json")
			return
		}
	}
	if gs.CaddyMemLimit, err = caddy.NormalizeMemLimit(gs.CaddyMemLimit); err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, err.Error())
		return
	}

	if h.generator.OPNsense() != nil && (gs.HTTPPort != prev.HTTPPort || gs.HTTPSPort != prev.HTTPSPort) {
		middleware.ErrorResponse(w, http.StatusConflict, "the listening ports are set in OPNsense; unlock them there under Services > CMDdy")
		return
	}

	// Only settings that change the generated Caddyfile mark hosts as pending.
	caddyfileChanged := gs.GlobalForceHTTPS != prev.GlobalForceHTTPS || gs.UnknownHostAction != prev.UnknownHostAction ||
		gs.UnknownHostRedirectURL != prev.UnknownHostRedirectURL || gs.UnknownHostHTML != prev.UnknownHostHTML ||
		gs.GeoIPDBPath != prev.GeoIPDBPath || gs.GeoIPMode != prev.GeoIPMode || gs.GeoIPCountries != prev.GeoIPCountries || gs.Fail2BanFile != prev.Fail2BanFile || gs.Fail2BanAllHosts != prev.Fail2BanAllHosts || gs.CrowdSecAllHosts != prev.CrowdSecAllHosts ||
		gs.CrowdSecAPIURL != prev.CrowdSecAPIURL || gs.CrowdSecAPIKey != prev.CrowdSecAPIKey ||
		gs.CrowdSecTickerInterval != prev.CrowdSecTickerInterval || gs.AppSecAllHosts != prev.AppSecAllHosts ||
		gs.AppSecURL != prev.AppSecURL || gs.AppSecFailOpen != prev.AppSecFailOpen || gs.StorageDir != prev.StorageDir ||
		gs.HTTPPort != prev.HTTPPort || gs.HTTPSPort != prev.HTTPSPort || gs.TrustedProxies != prev.TrustedProxies
	for _, p := range []int{gs.HTTPPort, gs.HTTPSPort} {
		if p < 0 || p > 65535 {
			middleware.ErrorResponse(w, http.StatusBadRequest, "ports must be between 1 and 65535 (0 = default)")
			return
		}
	}
	if gs.HTTPPort != 0 && gs.HTTPPort == gs.HTTPSPort {
		middleware.ErrorResponse(w, http.StatusBadRequest, "the HTTP and HTTPS ports must differ")
		return
	}
	if caddyfileChanged {
		if err := h.db.SaveGlobalSettings(&gs); err != nil {
			middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
			return
		}
	}
	if err := h.db.SaveSupervisorSettings(&gs); err != nil {
		middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
		return
	}
	h.supervisor.SetLogFormats(gs.CaddyAppLog, gs.CaddyAccessLog)
	h.appLog.Apply(gs.CMDdyLog)
	h.auditLog(r, "settings_update", fmt.Sprintf("Updated global settings: force_https=%v unknown_hosts=%s auto_start=%v auto_restart=%v max_attempts=%d delay=%ds logs=%s/%s/%s mem_limit=%q",
		gs.GlobalForceHTTPS, gs.UnknownHostAction, gs.AutoStartCaddy, gs.AutoRestartCaddy, gs.RestartMaxAttempts, gs.RestartDelaySeconds, gs.CaddyAppLog, gs.CaddyAccessLog, gs.CMDdyLog, gs.CaddyMemLimit))
	saved, _ := h.db.GetGlobalSettings()
	middleware.JSONResponse(w, http.StatusOK, h.shownSettings(saved))
}

// ========== Plugins / capabilities ==========

func (h *Handler) handleCapabilities(w http.ResponseWriter, r *http.Request) {
	caps, err := h.plugins.DetectCapabilities()
	resp := map[string]interface{}{
		"geoip":             caps.GeoIP,
		"l4":                caps.L4,
		"fail2ban":          caps.Fail2Ban,
		"crowdsec":          caps.CrowdSec,
		"crowdsec_l4":       caps.CrowdSecL4,
		"appsec":            caps.AppSec,
		"security":          caps.Security,
		"ratelimit":         caps.RateLimit,
		"remote_host":       caps.RemoteHost,
		"waf":               caps.WAF,
		"client_revocation": caps.ClientRevocation,
		"client_certs_on":   h.clientCertsOn(),
		"caddy_bin":         h.plugins.CaddyBin(),
		"caddy_available":   h.CaddyAvailable(),
		"caddy_problem":     h.caddyProblem(),
		"l4_matchers":       l4MatcherList(),
		"geoip_db":          h.geoipStatus(),
		"plugin_hints":      pluginHints,
		"dns_catalog":       models.DNSProviders,
	}
	if mods, merr := h.plugins.ListModules(); merr == nil {
		dns := []string{}
		for _, m := range mods {
			if strings.HasPrefix(m, "dns.providers.") {
				dns = append(dns, strings.TrimPrefix(m, "dns.providers."))
			}
		}
		resp["dns_providers"] = dns
	}
	if err != nil {
		resp["error"] = err.Error()
	}
	middleware.JSONResponse(w, http.StatusOK, resp)
}

// pluginHints names the Caddy plugin each optional feature needs (shown on greyed-out controls).
var pluginHints = map[string]string{
	"l4":                "github.com/mholt/caddy-l4",
	"geoip":             "github.com/porech/caddy-maxmind-geolocation",
	"fail2ban":          "github.com/Javex/caddy-fail2ban",
	"crowdsec":          "github.com/hslatman/caddy-crowdsec-bouncer/http",
	"crowdsec_l4":       "github.com/hslatman/caddy-crowdsec-bouncer/layer4",
	"appsec":            "github.com/hslatman/caddy-crowdsec-bouncer/appsec",
	"dns":               "github.com/caddy-dns/<provider> (for example github.com/caddy-dns/cloudflare)",
	"security":          "github.com/greenpau/caddy-security",
	"ratelimit":         "github.com/mholt/caddy-ratelimit",
	"remote_host":       "github.com/muety/caddy-remote-host",
	"waf":               "github.com/corazawaf/coraza-caddy/v2",
	"client_revocation": "github.com/gr33nbl00d/caddy-revocation-validator",
}

func l4MatcherList() []string {
	return []string{"any", "tls", "quic", "http", "ssh", "rdp", "postgres", "openvpn", "wireguard", "dns",
		"socks4", "socks5", "xmpp", "winbox", "proxy_protocol", "regexp", "custom"}
}

var _ = plugins.Capabilities{}
