package handlers

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Cerothen/CMDdy/internal/audit"
	"github.com/Cerothen/CMDdy/internal/auth"
	"github.com/Cerothen/CMDdy/internal/blocklist"
	"github.com/Cerothen/CMDdy/internal/caddy"
	"github.com/Cerothen/CMDdy/internal/caddyfile"
	"github.com/Cerothen/CMDdy/internal/certs"
	"github.com/Cerothen/CMDdy/internal/database"
	"github.com/Cerothen/CMDdy/internal/ddns"
	"github.com/Cerothen/CMDdy/internal/health"
	"github.com/Cerothen/CMDdy/internal/hoststats"
	"github.com/Cerothen/CMDdy/internal/localdns"
	"github.com/Cerothen/CMDdy/internal/logfile"
	"github.com/Cerothen/CMDdy/internal/middleware"
	"github.com/Cerothen/CMDdy/internal/models"
	"github.com/Cerothen/CMDdy/internal/notify"
	"github.com/Cerothen/CMDdy/internal/plugins"
	"github.com/Cerothen/CMDdy/internal/reqlog"
	"github.com/Cerothen/CMDdy/internal/sysinfo"
	"github.com/Cerothen/CMDdy/internal/threat"
	"github.com/Cerothen/CMDdy/internal/tunnel"
	"github.com/Cerothen/CMDdy/internal/updater"
	"github.com/Cerothen/CMDdy/internal/waflog"
	"github.com/Cerothen/CMDdy/internal/webtls"
)

// Handler holds all application dependencies.
type Handler struct {
	// reconcilePending's last answer (renders at most every few seconds).
	pendingMu   sync.Mutex
	pendingAt   time.Time
	pendingLast bool
	pendingVer  uint64
	certw       certWatch          // certificate reload and expiry watcher
	blocklists  *blocklist.Cache   // downloaded IP lists used by access lists
	appLog      *logfile.App       // CMDdy's own log (nil in tests)
	issuance    *certs.IssuanceLog // Caddy's certificate errors per name (from its log)
	waf         *waflog.Log        // recent firewall events (from Coraza's log lines)
	uiTLS       *webtls.Manager    // web UI certificate (nil = plain HTTP)
	live        liveHub
	routes      []apiRoute // registered API routes (for /api/openapi.json)
	db          *database.DB
	auth        *auth.AuthService
	supervisor  *caddy.Supervisor
	metrics     *caddy.MetricsCollector
	profiler    *caddy.ProfilingCollector
	generator   *caddyfile.Generator
	plugins     *plugins.Manager
	audit       *audit.Logger
	dataDir     string
	// yamlBin is caddy_bin from config.yaml (see yamlCaddyBin), read when the file had
	// the time yamlMod and size yamlSize; guarded by yamlMu.
	yamlMu     sync.Mutex
	yamlBin    string
	yamlMod    time.Time
	yamlSize   int64
	adoptMu    sync.Mutex // one switch to a new caddy_bin at a time
	runsOK     string     // the Caddy executable that last ran `caddy version` (path, size and time)
	threat     *threat.Engine
	history    *hoststats.Recorder
	health     *health.Monitor
	notifier   *notify.Notifier
	localdns   *localdns.Engine // Local DNS host override sync
	ddns       *ddns.Engine     // Dynamic DNS
	maint      maintState
	configFile string // config.yaml in use, for backups
	restoring  restoreState
	// resetPending is set when an admin asked to reset CMDdy to a fresh install: main
	// wipes the data directory after shutting down, then starts again.
	resetPending atomic.Bool
	// sys samples host OS statistics for the dashboard's system widgets.
	sys sysinfo.Sampler

	applyMu sync.Mutex // serialises generate + reload/start
	applied appliedCache
	// buildJob is the background Caddy build (setup guide or Build Center).
	buildJob buildJob
	autoMu   sync.Mutex // one automatic apply at a time
	reqlog   *reqlog.Store
	geo      geoDB         // the GeoIP database in use
	reqStats reqStatsCache // recent request history totals
	stopBg   chan struct{}
	tunnel   *tunnel.Manager
	tunStop  chan struct{}
	// builds are the port tunnel agent builds; listenAddr is CMDdy's UI address.
	builds     agentBuilds
	listenAddr string
	updates    *updater.Manager // CMDdy's own update check
	restart    func()           // shuts CMDdy down and starts it again (set by main)
	// opnsenseStatsKey reads the global statistics for OPNsense's pages ("" = not on OPNsense).
	opnsenseStatsKey string
}

// New creates a new Handler with all dependencies.
func New(db *database.DB, authSvc *auth.AuthService, sup *caddy.Supervisor,
	met *caddy.MetricsCollector, gen *caddyfile.Generator,
	plug *plugins.Manager, aud *audit.Logger) *Handler {
	h := &Handler{
		db:         db,
		auth:       authSvc,
		supervisor: sup,
		metrics:    met,
		profiler:   caddy.NewProfilingCollector(sup.AdminAPI()),
		generator:  gen,
		plugins:    plug,
		audit:      aud,
		dataDir:    gen.DataDir(),
		blocklists: blocklist.New(gen.DataDir()),
		yamlBin:    sup.CaddyBin(),
		threat:     threat.NewEngine(db, gen.DataDir()),
	}
	h.geo.path = gen.GeoIPDBPath
	sup.AddLineHook(h.threat.HandleLogLine)
	gen.AddProtectedPath(db.Path(), db.KeyPath())
	h.issuance = certs.NewIssuanceLog()
	sup.AddLineHook(h.issuance.HandleLogLine)
	h.waf = waflog.New(1000, caddyfile.WAFMarkerRuleID, caddyfile.WAFMarkerPrefix)
	sup.AddLineHook(h.waf.HandleLogLine)
	h.history = hoststats.New(db)
	h.health = health.NewMonitor(db, gen.DataDir(), h.history)
	h.health.SetUpstreamSource(met.UpstreamHealth)
	sup.AddLineHook(h.history.HandleLogLine)
	h.wireNotifications(sup)
	h.setupLocalDNS()
	h.health.OnPageShown = h.autoApplyForPage
	if err := db.MigrateStatusPageHosts(); err != nil {
		log.Printf("moving status page hosts onto the hosts: %v", err)
	}
	h.migrateStatusHost()
	h.migratePortalHosts()
	go h.sealSnapshots()
	h.cleanBackupUploads()
	_ = db.RecordAppliedHosts(true)
	h.setupTunnel()
	if gs, err := db.GetGlobalSettings(); err == nil {
		sup.SetLogFormats(gs.CaddyAppLog, gs.CaddyAccessLog)
	}
	h.setupUpdater()
	h.setupDDNS()
	gen.SetFeatures(func() (caddyfile.Features, bool) {
		mods, err := plug.ListModules()
		if err != nil || len(mods) == 0 {
			return caddyfile.Features{}, false
		}
		c := plugins.DetectCapabilitiesFromModules(mods)
		f := caddyfile.Features{Security: c.Security, RateLimit: c.RateLimit, RemoteHost: c.RemoteHost, Fail2Ban: c.Fail2Ban,
			CrowdSec: c.CrowdSec, CrowdSecL4: c.CrowdSecL4, AppSec: c.AppSec, GeoIP: c.GeoIP, L4: c.L4, DNS: map[string]bool{}, WAF: c.WAF, ClientRevocation: c.ClientRevocation}
		f.NamedRoutes = slices.Contains(mods, "http.handlers.invoke")
		for _, m := range mods {
			if strings.HasPrefix(m, "dns.providers.") {
				f.DNS[strings.TrimPrefix(m, "dns.providers.")] = true
			}
		}
		return f, true
	})
	h.threat.SetSupported(func() (bool, bool) {
		mods, err := plug.ListModules()
		if err != nil || len(mods) == 0 {
			return false, false
		}
		return plugins.DetectCapabilitiesFromModules(mods).Fail2Ban, true
	})
	return h
}

// StartThreatEngine runs the ban engine's maintenance loop (expiry, ban files).
func (h *Handler) StartThreatEngine() {
	go h.threat.Run(nil)
	go h.history.Run(h.stopBg)
	go h.health.Run(h.stopBg)
	go h.runCertExpiryChecks(h.stopBg)
	go h.runClientCRL(h.stopBg)
	go h.runErrorSpikeChecks(h.stopBg)
	go h.runSystemChecks(h.stopBg)
	go h.runMaintenance(h.stopBg)
	go h.runStatusPage(h.stopBg)
	go h.runAutoApplyWatch(h.stopBg)
	go h.runBlocklistRefresh(h.stopBg)
	go h.runGeoIPUpdates(h.stopBg)
	go h.updates.Run(h.stopBg)
	go h.localdns.Run(h.stopBg)
	go h.ddns.Run(h.stopBg)
	h.tunStop = make(chan struct{})
	go h.tunnel.Run(h.tunStop)
	if h.reqlog != nil {
		go h.reqlog.Run(h.stopBg)
	}
}

// SetListenAddr records CMDdy's own listen address (the default UDP port of new agents).
// SetAppLog hands over CMDdy's own log output and applies its saved format.
func (h *Handler) SetAppLog(a *logfile.App) {
	h.appLog = a
	if gs, err := h.db.GetGlobalSettings(); err == nil {
		a.Apply(gs.CMDdyLog)
	}
}

func (h *Handler) SetListenAddr(addr string) { h.listenAddr = addr }

// SetConfigFile records which config.yaml is in use (included in full backups).
func (h *Handler) SetConfigFile(p string) {
	h.configFile = p
	if st, err := os.Stat(p); err == nil {
		h.yamlMod, h.yamlSize = st.ModTime(), st.Size()
	}
	h.generator.AddProtectedPath(p)
}

// Shutdown writes buffered statistics.
func (h *Handler) Shutdown() {
	if h.tunStop != nil {
		close(h.tunStop)
		h.tunnel.Wait(3 * time.Second)
	}
	_ = h.history.Flush()
	if h.reqlog != nil {
		_ = h.reqlog.Close()
	}
}

// RegisterRoutes registers all API routes on the given ServeMux.
func (h *Handler) RegisterRoutes(realMux *http.ServeMux) {
	mux := &routeRecorder{mux: realMux, h: h}
	mux.HandleFunc("POST /api/login", h.handleLogin)
	mux.HandleFunc("POST /api/logout", h.handleLogout)
	mux.HandleFunc("GET /api/openapi.json", h.handleOpenAPI)
	mux.HandleFunc("POST /api/passkeys/login/begin", h.handlePasskeyLoginBegin)
	mux.HandleFunc("POST /api/passkeys/login/finish", h.handlePasskeyLoginFinish)
	mux.HandleFunc("GET /api/sso/providers", h.handleSSOProviders)
	mux.HandleFunc("GET /api/sso/{id}/start", h.handleSSOStart)
	mux.HandleFunc("GET /api/sso/{id}/callback", h.handleSSOCallback)
	mux.HandleFunc("POST /api/sso/{id}/acs", h.handleSSOACS)
	mux.HandleFunc("GET /api/sso/{id}/metadata", h.handleSSOMetadata)

	authMw := middleware.AuthRequired(h.auth)
	// Every route checks the feature permission of its area: GET needs view, changes need edit.
	authed := func(next http.HandlerFunc) http.Handler { return authMw(h.featureGuard("view", next)) }
	editorMw := func(next http.HandlerFunc) http.Handler {
		return authMw(h.featureGuard("edit", next))
	}
	adminMw := func(next http.HandlerFunc) http.Handler {
		mux.nextAdmin = true
		return authMw(middleware.AdminRequired(next))
	}

	mux.Handle("GET /api/me", authed(h.handleMe))
	mux.Handle("PUT /api/me/theme", authMw(http.HandlerFunc(h.handleSetTheme)))
	mux.Handle("PUT /api/me/language", authMw(http.HandlerFunc(h.handleSetLanguage)))
	mux.Handle("GET /api/me/dashboard", authMw(http.HandlerFunc(h.handleDashboardPrefs)))
	mux.Handle("PUT /api/me/dashboard", authMw(http.HandlerFunc(h.handleDashboardPrefs)))
	mux.Handle("DELETE /api/me/dashboard", authMw(http.HandlerFunc(h.handleDashboardPrefs)))
	mux.Handle("GET /api/settings/sso", adminMw(h.handleGetSSOSettings))
	mux.Handle("PUT /api/settings/sso", adminMw(h.handleSaveSSOSettings))
	mux.Handle("GET /api/updates", adminMw(h.handleGetUpdates))
	mux.Handle("PUT /api/updates/settings", adminMw(h.handleSaveUpdateSettings))
	mux.Handle("POST /api/updates/check", adminMw(h.handleCheckUpdates))
	mux.Handle("POST /api/updates/install", adminMw(h.handleInstallUpdate))
	mux.Handle("GET /api/updates/releases", adminMw(h.handleListReleases))
	mux.Handle("POST /api/settings/sso/{id}/check", adminMw(h.handleCheckSSO))
	mux.Handle("GET /api/me/passkeys", authMw(http.HandlerFunc(h.handleListPasskeys)))
	mux.Handle("POST /api/me/passkeys/begin", authMw(http.HandlerFunc(h.handlePasskeyRegisterBegin)))
	mux.Handle("POST /api/me/passkeys/finish", authMw(http.HandlerFunc(h.handlePasskeyRegisterFinish)))
	mux.Handle("DELETE /api/me/passkeys/{id}", authMw(http.HandlerFunc(h.handleDeletePasskey)))
	mux.Handle("GET /api/tokens", authMw(http.HandlerFunc(h.handleListTokens)))
	mux.Handle("POST /api/tokens", authMw(http.HandlerFunc(h.handleCreateToken)))
	mux.Handle("DELETE /api/tokens/{id}", authMw(http.HandlerFunc(h.handleDeleteToken)))
	mux.Handle("GET /api/me/2fa", authed(h.handleGet2FA))
	mux.Handle("POST /api/me/2fa/setup", authed(h.handleSetup2FA))
	mux.Handle("POST /api/me/2fa/enable", authed(h.handleEnable2FA))
	mux.Handle("POST /api/me/2fa/disable", authed(h.handleDisable2FA))

	// Dashboard / status / telemetry
	mux.Handle("GET /api/status", authed(h.handleStatus))
	mux.Handle("GET /api/metrics", authed(h.handleMetrics))
	mux.Handle("GET /api/profiling", authed(h.handleProfiling))
	mux.Handle("GET /api/profiling/download", editorMw(h.handleProfilingDownload))
	// Statistics for other tools: a personal API token, or the static read-only statistics key.
	mux.Handle("GET /api/stats", h.statsKeyOr(authed(h.handleStatsAPI)))
	mux.Handle("GET /api/stats/metrics", h.statsKeyOr(authed(h.handleStatsAPI)))
	mux.HandleFunc("GET /api/opnsense/localdns", h.handleOPNsenseLocalDNS)
	mux.HandleFunc("POST /api/opnsense/localdns", h.handleOPNsenseLocalDNSSave)
	mux.Handle("GET /api/stats/sites", authed(h.handleSiteStats))
	mux.Handle("GET /api/stats/live", authed(h.handleLiveStats))
	mux.Handle("POST /api/stats/sites/reset", editorMw(h.handleResetSiteStats))

	// Caddy control
	mux.Handle("POST /api/caddy/start", h.anyEditMw(h.handleCaddyStart))
	mux.Handle("POST /api/caddy/stop", authMw(h.stopGuard(h.handleCaddyStop)))
	mux.Handle("POST /api/caddy/reload", h.anyEditMw(h.handleCaddyReload))
	mux.Handle("POST /api/caddy/validate", h.anyEditMw(h.handleCaddyValidate))
	mux.Handle("GET /api/caddy/missing-plugins", authed(h.handleMissingPlugins))
	mux.Handle("GET /api/caddy/logs", authed(h.handleCaddyLogs))
	mux.Handle("GET /api/caddy/logs/stream", authed(h.handleCaddyLogStream))
	mux.Handle("GET /api/caddyfile/export", authed(h.handleExportAll))
	mux.Handle("GET /api/caddyfile/diff", authed(h.handleConfigDiff))
	mux.Handle("GET /api/snapshots", authed(h.handleListSnapshots))
	mux.Handle("POST /api/snapshots", editorMw(h.handleCreateSnapshot))
	mux.Handle("PUT /api/snapshots/settings", adminMw(h.handleSnapshotSettings))
	mux.Handle("GET /api/snapshots/{name}", authed(h.handleSnapshotCaddyfile))
	mux.Handle("POST /api/snapshots/{name}/pin", editorMw(h.handlePinSnapshot))
	mux.Handle("POST /api/snapshots/{name}/restore", adminMw(h.handleRestoreSnapshot))
	mux.Handle("DELETE /api/snapshots/{name}", editorMw(h.handleDeleteSnapshot))
	mux.Handle("GET /api/backup", adminMw(h.handleFullBackup))
	mux.Handle("POST /api/backup/upload", adminMw(h.handleUploadBackup))
	mux.Handle("DELETE /api/backup/upload/{id}", adminMw(h.handleDiscardBackup))
	mux.Handle("POST /api/backup/restore", adminMw(h.handleRestoreBackup))

	// Hosts
	mux.Handle("GET /api/templates", authed(h.handleListTemplates))
	mux.Handle("GET /api/templates/export", authed(h.handleExportTemplates))
	// Templates are shared by all users. Viewers get edit on the hosts feature by default
	// (per-host tags decide what they may change), so writes also need an edit grant.
	templateEditMw := func(next http.HandlerFunc) http.Handler {
		return h.anyEditMw(h.featureGuard("edit", next).ServeHTTP)
	}
	mux.Handle("POST /api/templates/import", templateEditMw(h.handleImportTemplates))
	mux.Handle("POST /api/templates", templateEditMw(h.handleSaveTemplate))
	mux.Handle("PUT /api/templates/{id}", templateEditMw(h.handleSaveTemplate))
	mux.Handle("DELETE /api/templates/{id}", templateEditMw(h.handleDeleteTemplate))
	mux.Handle("POST /api/templates/{id}/apply", templateEditMw(h.handleApplyTemplate))
	mux.Handle("GET /api/hosts", authed(h.handleListHosts))
	mux.Handle("POST /api/hosts", h.anyEditMw(h.handleCreateHost))
	mux.Handle("PUT /api/hosts/reorder", h.anyEditMw(h.handleReorderHosts))
	mux.Handle("GET /api/hosts/{id}", authed(h.handleGetHost))
	mux.Handle("PUT /api/hosts/{id}", h.anyEditMw(h.handleUpdateHost))
	mux.Handle("DELETE /api/hosts/{id}", h.anyEditMw(h.handleDeleteHost))
	mux.Handle("POST /api/hosts/{id}/duplicate", h.anyEditMw(h.handleDuplicateHost))
	mux.Handle("POST /api/hosts/{id}/maintenance", h.anyEditMw(h.handleHostMaintenance))
	mux.Handle("PUT /api/hosts/{id}/status-page", h.anyEditMw(h.handleSaveHostStatusPage))
	mux.Handle("POST /api/hosts/{id}/revert", h.anyEditMw(h.handleRevertHost))
	mux.Handle("GET /api/hosts/{id}/preview", authed(h.handleHostPreview))
	mux.Handle("GET /api/hosts/{id}/export", authed(h.handleHostExport))
	mux.Handle("GET /api/hosts/{id}/lines", authed(h.handleHostLines))
	mux.Handle("GET /api/hosts/{id}/custom-blocks", authed(h.handleListCustomBlocks))

	// Routes (nested under hosts)
	mux.Handle("GET /api/hosts/{id}/routes", authed(h.handleListRoutes))
	mux.Handle("POST /api/hosts/{id}/routes", h.anyEditMw(h.handleCreateRoute))
	mux.Handle("PUT /api/hosts/{id}/routes/reorder", h.anyEditMw(h.handleReorderRoutes))
	mux.Handle("GET /api/routes/{id}", authed(h.handleGetRoute))
	mux.Handle("PUT /api/routes/{id}", h.anyEditMw(h.handleUpdateRoute))
	mux.Handle("DELETE /api/routes/{id}", h.anyEditMw(h.handleDeleteRoute))

	// Custom blocks
	mux.Handle("POST /api/custom-blocks", adminMw(h.handleCreateCustomBlock))
	mux.Handle("GET /api/routes/{id}/lines", authed(h.handleRouteLines))
	mux.Handle("PUT /api/custom-blocks/{id}", adminMw(h.handleUpdateCustomBlock))
	mux.Handle("DELETE /api/custom-blocks/{id}", adminMw(h.handleDeleteCustomBlock))

	// Forward Auth providers
	mux.Handle("GET /api/forward-auth", authed(h.handleListForwardAuth))
	mux.Handle("POST /api/forward-auth", editorMw(h.handleCreateForwardAuth))
	mux.Handle("PUT /api/forward-auth/{id}", editorMw(h.handleUpdateForwardAuth))
	mux.Handle("DELETE /api/forward-auth/{id}", editorMw(h.handleDeleteForwardAuth))

	// Basic auth groups
	mux.Handle("GET /api/requests", authed(h.handleSearchRequests))
	mux.Handle("GET /api/requests/summary", authed(h.handleRequestSummary))
	mux.Handle("GET /api/requests/countries", authed(h.handleRequestCountries))
	mux.Handle("GET /api/requests/export", authed(h.handleExportRequests))
	mux.Handle("GET /api/requests/settings", authed(h.handleGetRequestSettings))
	mux.Handle("PUT /api/requests/settings", adminMw(h.handleSaveRequestSettings))
	mux.Handle("DELETE /api/requests", adminMw(h.handleClearRequests))
	mux.Handle("GET /api/requests/provinces", authed(h.handleProvinceFill))
	mux.Handle("POST /api/requests/provinces", adminMw(h.handleStartProvinceFill))
	mux.Handle("DELETE /api/requests/provinces", adminMw(h.handleCancelProvinceFill))
	mux.Handle("GET /api/requests/{id}", authed(h.handleGetRequest))
	mux.Handle("GET /api/access-lists", authed(h.handleListAccessLists))
	mux.Handle("GET /api/access-usage", authed(h.handleAccessUsage))
	mux.Handle("POST /api/access-lists", editorMw(h.handleCreateAccessList))
	mux.Handle("PUT /api/access-lists/{id}", editorMw(h.handleUpdateAccessList))
	mux.Handle("DELETE /api/access-lists/{id}", editorMw(h.handleDeleteAccessList))
	mux.Handle("POST /api/access-lists/{id}/refresh", editorMw(h.handleRefreshAccessList))
	mux.Handle("POST /api/hosts/{id}/access-list", h.anyEditMw(h.handleAccessListFromHost))
	mux.Handle("GET /api/ratelimit", authed(h.handleGetRateLimit))
	mux.Handle("PUT /api/ratelimit", editorMw(h.handleSaveRateLimit))
	mux.Handle("GET /api/security", authed(h.handleGetSecurity))
	mux.Handle("PUT /api/security", adminMw(h.handleSaveSecurity))
	mux.Handle("GET /api/security/users", adminMw(h.handleListSecUsers))
	mux.Handle("POST /api/security/users", adminMw(h.handleSaveSecUser))

	mux.Handle("GET /api/basic-auth", authed(h.handleListBasicAuthGroups))
	mux.Handle("POST /api/basic-auth", editorMw(h.handleCreateBasicAuthGroup))
	mux.Handle("PUT /api/basic-auth/{id}", h.inlineAuthMw(h.handleUpdateBasicAuthGroup))
	mux.Handle("DELETE /api/basic-auth/{id}", editorMw(h.handleDeleteBasicAuthGroup))
	mux.Handle("GET /api/basic-auth/files", editorMw(h.handleListBasicAuthFiles))
	mux.Handle("GET /api/basic-auth/files/{name}", editorMw(h.handleReadBasicAuthFile))
	mux.Handle("PUT /api/basic-auth/files/{name}", editorMw(h.handleWriteBasicAuthFile))
	mux.Handle("POST /api/basic-auth/hash", h.inlineAuthMw(h.handleHashPassword))

	// TLS + global settings
	mux.Handle("GET /api/tls", authed(h.handleGetTLS))
	mux.Handle("PUT /api/tls", editorMw(h.handleSaveTLS))
	mux.Handle("GET /api/settings", authed(h.handleGetSettings))
	mux.Handle("PUT /api/settings", editorMw(h.handleSaveSettings))
	mux.Handle("GET /api/settings/error-pages", authed(h.handleGetErrorPages))
	mux.Handle("PUT /api/settings/error-pages", editorMw(h.handleSaveErrorPages))
	mux.Handle("POST /api/settings/error-pages/preview", editorMw(h.handleErrorPagePreview))
	mux.Handle("GET /api/site-list", authMw(http.HandlerFunc(h.handleGetSiteList)))
	mux.Handle("PUT /api/settings/site-list", editorMw(h.handleSaveSiteList))

	// Certificate Center
	mux.Handle("GET /api/ui-tls", authed(func(w http.ResponseWriter, r *http.Request) {
		middleware.JSONResponse(w, http.StatusOK, h.uiTLSInfo())
	}))
	mux.Handle("GET /api/certs/in-use", authed(func(w http.ResponseWriter, r *http.Request) {
		middleware.JSONResponse(w, http.StatusOK, h.certsInUseFor(r))
	}))
	mux.Handle("POST /api/certs/check", editorMw(func(w http.ResponseWriter, r *http.Request) {
		h.checkCertificates()
		middleware.JSONResponse(w, http.StatusOK, h.certsInUseFor(r))
	}))
	mux.Handle("GET /api/hosts/{id}/stats", authed(h.handleHostStats))
	mux.Handle("DELETE /api/hosts/{id}/stats", h.anyEditMw(h.handleClearHostStats))
	mux.Handle("POST /api/hosts/{id}/errors/clear", h.anyEditMw(h.handleClearHostErrors))
	mux.Handle("POST /api/hosts/{id}/test-request", authed(h.handleTestRequest))
	mux.Handle("POST /api/test-request", authed(h.handleTestRequest))
	mux.Handle("POST /api/test-upstream", h.anyEditMw(h.handleTestUpstream))
	mux.Handle("POST /api/hosts/bulk", h.anyEditMw(h.handleBulkHosts))
	mux.Handle("GET /api/health/providers", authed(h.handleHealthProviders))
	mux.Handle("GET /api/health/summary", authed(h.handleHealthSummary))
	mux.Handle("POST /api/hosts/{id}/health/check", authed(h.handleHealthCheckNow))
	mux.Handle("GET /api/health", authed(h.handleHealthList))
	mux.Handle("GET /api/health/settings", authed(h.handleGetHealthSettings))
	mux.Handle("PUT /api/health/settings", editorMw(h.handleSaveHealthSettings))
	mux.Handle("GET /api/health/preview", authed(h.handleHealthPreview))
	mux.Handle("GET /api/stats/history/settings", authed(h.handleGetStatsSettings))
	mux.Handle("PUT /api/stats/history/settings", editorMw(h.handleSaveStatsSettings))
	mux.Handle("POST /api/stats/history/condense", editorMw(h.handleCondenseStats))
	mux.Handle("GET /api/threat/waf", authed(h.handleGetWAF))
	mux.Handle("PUT /api/threat/waf", editorMw(h.handleSaveWAF))
	mux.Handle("GET /api/threat/waf/events", authed(h.handleWAFEvents))
	mux.Handle("POST /api/threat/waf/exclusions", h.anyEditMw(h.handleCreateWAFExclusion))
	mux.Handle("DELETE /api/threat/waf/exclusions/{id}", h.anyEditMw(h.handleDeleteWAFExclusion))
	mux.Handle("GET /api/threat/settings", authed(h.handleGetThreatSettings))
	mux.Handle("PUT /api/threat/settings", editorMw(h.handleSaveThreatSettings))
	mux.Handle("GET /api/threat/bans", authed(h.handleListBans))
	mux.Handle("POST /api/threat/bans", h.anyEditMw(h.handleCreateBan))
	mux.Handle("POST /api/threat/unban", h.unbanMw(h.handleUnban))
	mux.Handle("GET /api/threat/summary", authed(h.handleThreatSummary))
	mux.Handle("GET /api/threat/crowdsec/decisions", authed(h.handleCrowdSecDecisions))
	mux.Handle("GET /api/threat/crowdsec/lookup", authed(h.handleCrowdSecLookup))
	mux.Handle("POST /api/threat/crowdsec/ban", h.anyEditMw(h.handleCrowdSecBan))
	mux.Handle("POST /api/threat/crowdsec/unban", h.unbanMw(h.handleCrowdSecUnban))
	mux.Handle("GET /api/settings/stats-api", adminMw(h.handleGetStatsAPI))
	mux.Handle("PUT /api/settings/stats-api", adminMw(h.handleSaveStatsAPI))
	mux.Handle("POST /api/settings/stats-api/token", adminMw(h.handleNewStatsToken))
	mux.Handle("GET /api/settings/status-page", adminMw(h.handleGetStatusPage))
	mux.Handle("GET /api/setup/dns", adminMw(h.handleSetupDNS))
	mux.Handle("GET /api/setup/caddy-build", adminMw(h.handleBuildStatus))
	mux.Handle("POST /api/setup/caddy-build", adminMw(h.handleSetupBuildStart))
	mux.Handle("POST /api/setup/complete", adminMw(h.handleSetupComplete))
	mux.Handle("POST /api/system/reset", adminMw(h.handleFactoryReset))
	mux.Handle("GET /api/dashboard/system", authed(h.handleSystemInfo))
	mux.Handle("PUT /api/settings/status-page", adminMw(h.handleSaveStatusPage))
	mux.Handle("POST /api/settings/status-page/preview", adminMw(h.handleStatusPagePreview))
	mux.Handle("GET /api/dashboard/stats", authed(h.handleDashboardStats))
	mux.Handle("GET /api/dashboard/integrations", adminMw(h.handleDashboardIntegrations))
	mux.Handle("GET /api/settings/tunnel", authed(h.handleGetTunnel))
	mux.Handle("GET /api/settings/tunnel/status", authed(h.handleTunnelStatus))
	mux.Handle("GET /api/settings/tunnel/history", authed(h.handleTunnelHistory))
	mux.Handle("GET /api/settings/tunnel/logs", authed(h.handleTunnelLogs))
	mux.Handle("PUT /api/settings/tunnel", adminMw(h.handleSaveTunnel))
	mux.Handle("POST /api/settings/tunnel/restart", adminMw(h.handleRestartTunnel))
	mux.Handle("GET /api/settings/tunnel/wg", adminMw(h.handleGetWG))
	mux.Handle("POST /api/settings/tunnel/wg/regenerate", adminMw(h.handleRegenerateWG))
	mux.Handle("POST /api/settings/tunnel/agents", adminMw(h.handleCreateWGAgent))
	mux.Handle("PUT /api/settings/tunnel/agents/{id}", adminMw(h.handleUpdateWGAgent))
	mux.Handle("DELETE /api/settings/tunnel/agents/{id}", adminMw(h.handleDeleteWGAgent))
	mux.Handle("POST /api/settings/tunnel/agents/{id}/reconnect", adminMw(h.handleReconnectWGAgent))
	mux.Handle("POST /api/settings/tunnel/agents/{id}/build", adminMw(h.handleBuildWGAgent))
	mux.Handle("GET /api/settings/tunnel/agents/{id}/build", adminMw(h.handleWGAgentBuildStatus))
	mux.Handle("GET /api/settings/tunnel/agents/{id}/download", adminMw(h.handleDownloadWGAgent))
	mux.Handle("GET /api/settings/tunnel/agents/{id}/config", adminMw(h.handleExportWGAgent))
	mux.Handle("POST /api/settings/tunnel/shared-agent/{platform}/build", adminMw(h.handleBuildSharedAgent))
	mux.Handle("GET /api/settings/tunnel/shared-agent/{platform}/build", adminMw(h.handleSharedAgentBuildStatus))
	mux.Handle("GET /api/settings/tunnel/shared-agent/{platform}/download", adminMw(h.handleDownloadSharedAgent))
	mux.Handle("POST /api/settings/tunnel/enabled", adminMw(h.handleTunnelEnabled))
	mux.Handle("POST /api/settings/tunnel/forget-hostkey", adminMw(h.handleForgetTunnelHostKey))
	mux.Handle("POST /api/settings/tunnel/setup-key", adminMw(h.handleTunnelSetupKey))
	mux.Handle("GET /api/notify", authed(h.handleGetNotify))
	mux.Handle("POST /api/notify/channels", editorMw(h.handleCreateNotifyChannel))
	mux.Handle("PUT /api/notify/channels/{id}", editorMw(h.handleUpdateNotifyChannel))
	mux.Handle("DELETE /api/notify/channels/{id}", editorMw(h.handleDeleteNotifyChannel))
	mux.Handle("POST /api/notify/channels/when", editorMw(h.handleBulkNotifyWhen))
	mux.Handle("POST /api/notify/test", editorMw(h.handleTestNotify))
	mux.Handle("GET /api/notify/history", authed(h.handleNotifyHistory))
	mux.Handle("PUT /api/notify/retention", editorMw(h.handleNotifyRetention))
	mux.Handle("GET /api/localdns", adminMw(h.handleGetLocalDNS))
	mux.Handle("PUT /api/localdns/settings", adminMw(h.handleSaveLocalDNSSettings))
	mux.Handle("POST /api/localdns/servers", adminMw(h.handleSaveLocalDNSServer))
	mux.Handle("PUT /api/localdns/servers/{id}", adminMw(h.handleSaveLocalDNSServer))
	mux.Handle("DELETE /api/localdns/servers/{id}", adminMw(h.handleDeleteLocalDNSServer))
	mux.Handle("POST /api/localdns/test", adminMw(h.handleTestLocalDNS))
	mux.Handle("POST /api/localdns/sync", adminMw(h.handleLocalDNSSync))
	mux.Handle("GET /api/ddns", adminMw(h.handleGetDDNS))
	mux.Handle("PUT /api/ddns/settings", adminMw(h.handleSaveDDNSSettings))
	mux.Handle("POST /api/ddns/lookups", adminMw(h.handleSaveDDNSLookup))
	mux.Handle("PUT /api/ddns/lookups/{id}", adminMw(h.handleSaveDDNSLookup))
	mux.Handle("DELETE /api/ddns/lookups/{id}", adminMw(h.handleDeleteDDNSLookup))
	mux.Handle("POST /api/ddns/lookups/order", adminMw(h.handleOrderDDNSLookups))
	mux.Handle("POST /api/ddns/lookups/test", adminMw(h.handleTestDDNSLookup))
	mux.Handle("POST /api/ddns/updaters", adminMw(h.handleSaveDDNSUpdater))
	mux.Handle("PUT /api/ddns/updaters/{id}", adminMw(h.handleSaveDDNSUpdater))
	mux.Handle("DELETE /api/ddns/updaters/{id}", adminMw(h.handleDeleteDDNSUpdater))
	mux.Handle("POST /api/ddns/updaters/preview", adminMw(h.handlePreviewDDNSUpdater))
	mux.Handle("POST /api/ddns/check", adminMw(h.handleDDNSCheck))
	mux.Handle("POST /api/ddns/update", adminMw(h.handleDDNSUpdate))
	mux.Handle("GET /api/geoip/status", authed(h.handleGeoIPStatus))
	mux.Handle("GET /api/geoip/provinces", authed(h.handleGeoIPProvinces))
	mux.Handle("POST /api/geoip/download", editorMw(h.handleGeoIPDownload))
	mux.Handle("POST /api/hosts/import", h.anyEditMw(h.handleHostImport))
	mux.Handle("POST /api/import/preview", h.anyEditMw(h.handleImportPreview))
	mux.Handle("POST /api/import/apply", h.anyEditMw(h.handleImportApply))
	mux.Handle("GET /api/hosts/{id}/bundle", authed(h.handleHostBundle))

	mux.Handle("GET /api/certs", authed(h.handleListCerts))
	mux.Handle("GET /api/certs/download", authed(h.handleDownloadCert))
	mux.Handle("POST /api/certs/renew", adminMw(h.handleRenewCert))
	mux.Handle("DELETE /api/certs", adminMw(h.handleDeleteCert))
	mux.Handle("POST /api/certs/bulk", editorMw(h.handleBulkCerts))
	mux.Handle("GET /api/certs/ca-root", authed(h.handleDownloadCARoot))
	mux.Handle("GET /api/dns-providers", authed(h.handleListDNSProviders))
	mux.Handle("POST /api/dns-providers", editorMw(h.handleCreateDNSProvider))
	mux.Handle("PUT /api/dns-providers/{id}", editorMw(h.handleUpdateDNSProvider))
	mux.Handle("DELETE /api/dns-providers/{id}", editorMw(h.handleDeleteDNSProvider))
	mux.Handle("GET /api/custom-certs", authed(h.handleListCustomCerts))
	mux.Handle("POST /api/custom-certs", editorMw(h.handleImportCustomCert))
	mux.Handle("DELETE /api/custom-certs/{id}", editorMw(h.handleDeleteCustomCert))
	mux.Handle("GET /api/client-certs/settings", adminMw(h.handleClientCertSettings))
	mux.Handle("PUT /api/client-certs/settings", adminMw(h.handleClientCertSettings))
	mux.Handle("POST /api/client-certs/ca", adminMw(h.handleCreateClientCA))
	mux.Handle("GET /api/client-certs/ca.pem", authed(h.handleClientCAPEM))
	mux.Handle("GET /api/client-certs", adminMw(h.handleListClientCerts))
	mux.Handle("POST /api/client-certs", adminMw(h.handleIssueClientCert))
	mux.Handle("POST /api/client-certs/bulk", adminMw(h.handleBulkClientCerts))
	mux.Handle("POST /api/client-certs/{id}/revoke", adminMw(h.handleRevokeClientCert))
	mux.Handle("DELETE /api/client-certs/{id}", adminMw(h.handleDeleteClientCert))
	mux.Handle("GET /api/client-certs/{id}/pem", authMw(http.HandlerFunc(h.handleClientCertPEM)))
	mux.Handle("GET /api/me/client-certs", authMw(http.HandlerFunc(h.handleMyClientCerts)))
	mux.Handle("GET /api/hosts/client-cert-options", authed(h.handleClientAuthOptions))
	mux.Handle("GET /api/wildcards", authed(h.handleListWildcards))
	mux.Handle("POST /api/wildcards", editorMw(h.handleCreateWildcard))
	mux.Handle("PUT /api/wildcards/{id}", editorMw(h.handleUpdateWildcard))
	mux.Handle("DELETE /api/wildcards/{id}", editorMw(h.handleDeleteWildcard))

	// Plugins
	mux.Handle("GET /api/plugins", authed(h.handleListPlugins))
	mux.Handle("POST /api/plugins", adminMw(h.handleAddPlugin))
	mux.Handle("DELETE /api/plugins/{id}", editorMw(h.handleDeletePlugin))
	mux.Handle("GET /api/plugins/modules", authed(h.handleListModules))
	mux.Handle("GET /api/plugins/geoip-support", authed(h.handleGeoIPSupport))
	mux.Handle("GET /api/plugins/capabilities", authed(h.handleCapabilities))
	mux.Handle("POST /api/plugins/build", adminMw(h.handleBuildCaddy))
	mux.Handle("GET /api/plugins/build", adminMw(h.handleBuildStatus))
	mux.Handle("POST /api/plugins/build/cancel", adminMw(h.handleCancelBuild))
	mux.Handle("GET /api/plugins/build/check", adminMw(h.handleBuildCheck))
	mux.Handle("POST /api/plugins/ensure", adminMw(h.handleEnsurePlugins))
	mux.Handle("GET /api/plugins/toolchain", editorMw(h.handleToolchain))
	mux.Handle("POST /api/plugins/clean", adminMw(h.handleCleanBuild))
	mux.Handle("GET /api/caddy/binaries", authed(h.handleListBinaries))
	mux.Handle("PUT /api/caddy/binary", adminMw(h.handleSelectBinary))
	mux.Handle("DELETE /api/caddy/binaries/{name}", adminMw(h.handleDeleteBinary))
	mux.Handle("POST /api/caddy/binaries/upload", adminMw(h.handleUploadBinary))
	mux.Handle("POST /api/caddy/binaries/download", adminMw(h.handleDownloadOfficialBinary))
	mux.Handle("GET /api/caddy/binaries/{name}/download", adminMw(h.handleDownloadBinary))
	mux.Handle("GET /api/caddy/binaries/modules", authed(h.handleBinaryModules))
	mux.Handle("GET /api/caddy/process", authed(h.handleProcessInfo))

	// Users (admin only)
	mux.Handle("GET /api/groups", adminMw(h.handleListGroups))
	mux.Handle("POST /api/groups", adminMw(h.handleSaveGroup))
	mux.Handle("PUT /api/groups/{id}", adminMw(h.handleSaveGroup))
	mux.Handle("DELETE /api/groups/{id}", adminMw(h.handleDeleteGroup))
	mux.Handle("GET /api/users", adminMw(h.handleListUsers))
	mux.Handle("GET /api/users/2fa", adminMw(h.handleList2FA))
	mux.Handle("DELETE /api/users/2fa", adminMw(h.handleReset2FA))
	mux.Handle("POST /api/users", adminMw(h.handleCreateUser))
	mux.Handle("PUT /api/users/{id}", adminMw(h.handleUpdateUser))
	mux.Handle("DELETE /api/users/{id}", adminMw(h.handleDeleteUser))
	mux.Handle("GET /api/users/{id}/account", adminMw(h.handleUserAccount))
	mux.Handle("PUT /api/users/{id}/prefs", adminMw(h.handleSetUserPrefs))
	mux.Handle("DELETE /api/users/{id}/2fa", adminMw(h.handleResetUser2FA))
	mux.Handle("GET /api/security-tags", authed(h.handleListSecurityTags))

	// Audit log
	mux.Handle("GET /api/audit", authed(h.handleListAudit))
}

// ========== Helpers ==========

func (h *Handler) parseID(r *http.Request) (int64, error) {
	idStr := r.PathValue("id")
	if idStr == "" {
		return 0, fmt.Errorf("missing id")
	}
	return strconv.ParseInt(idStr, 10, 64)
}

func (h *Handler) auditLog(r *http.Request, action, details string) {
	sess := middleware.GetUserFromContext(r)
	if sess != nil {
		if sess.Token() {
			details += fmt.Sprintf(" [API token %q]", sess.TokenName)
		}
		_ = h.audit.Log(&sess.UserID, sess.Username, action, details)
	} else {
		_ = h.audit.LogSystem(action, details)
	}
}

func decodeJSON(r *http.Request, v interface{}) error {
	dec := json.NewDecoder(http.MaxBytesReader(nil, r.Body, 4<<20))
	return dec.Decode(v)
}

func sendDownload(w http.ResponseWriter, filename, contentType string, data []byte) {
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", filename))
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
}

func slugify(s string) string {
	var b strings.Builder
	for _, c := range strings.ToLower(s) {
		switch {
		case c >= 'a' && c <= 'z', c >= '0' && c <= '9':
			b.WriteRune(c)
		case b.Len() > 0 && !strings.HasSuffix(b.String(), "-"):
			b.WriteRune('-')
		}
	}
	out := strings.Trim(b.String(), "-")
	if out == "" {
		out = "host"
	}
	return out
}

// ========== Auth Handlers ==========

func (h *Handler) handleLogin(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
		Code     string `json:"code"`
	}
	if middleware.CrossSite(r) {
		middleware.ErrorResponse(w, http.StatusForbidden, "request from another site refused")
		return
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if wait := loginThrottle.blocked(r, req.Username); wait > 0 {
		w.Header().Set("Retry-After", strconv.Itoa(int(wait.Seconds())+1))
		middleware.ErrorResponse(w, http.StatusTooManyRequests, fmt.Sprintf("too many failed sign-ins; try again in %s", wait.Round(time.Second)))
		return
	}
	sess, err := h.auth.Authenticate(req.Username, req.Password)
	if err != nil {
		loginThrottle.fail(r, req.Username)
		_ = h.audit.LogSystem("login_failed", fmt.Sprintf("Failed login for %q from %s", req.Username, r.RemoteAddr))
		middleware.ErrorResponse(w, http.StatusUnauthorized, "invalid credentials")
		return
	}
	// Two-factor sign-in: the password was right, now the authenticator code must be too.
	if required, ok := h.checkSecondFactor(sess.Username, req.Code); required && !ok {
		_ = h.auth.Logout(sess.ID)
		msg := "enter the 6-digit code from your authenticator app"
		if strings.TrimSpace(req.Code) != "" {
			loginThrottle.fail(r, req.Username)
			_ = h.audit.LogSystem("login_failed", fmt.Sprintf("Wrong two-factor code for %q from %s", req.Username, r.RemoteAddr))
			msg = "that code doesn't match; try the newest code (or a recovery code)"
		}
		middleware.JSONResponse(w, http.StatusUnauthorized, map[string]any{"error": msg, "totp_required": true})
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name:     "cmddy_session",
		Value:    sess.ID,
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
		Secure:   r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https"),
		Expires:  sess.ExpiresAt,
	})
	_ = h.audit.Log(&sess.UserID, sess.Username, "login", fmt.Sprintf("User %s logged in", sess.Username))
	middleware.JSONResponse(w, http.StatusOK, map[string]interface{}{"user": h.meInfo(sess)})
}

func (h *Handler) meInfo(sess *models.Session) map[string]interface{} {
	perms := h.auth.GetUserPermissions(sess)
	if perms == nil {
		perms = []models.UserPermission{}
	}
	canEditAny := sess.Role == "admin" || sess.Role == "editor"
	for _, p := range perms {
		if p.Permission == "edit" {
			canEditAny = true
		}
	}
	return map[string]interface{}{
		"user_id":      sess.UserID,
		"username":     sess.Username,
		"role":         sess.Role,
		"permissions":  perms,
		"can_edit_any": canEditAny,
		"effective":    h.auth.Effective(sess),
		"theme":        h.db.GetUserTheme(sess.UserID),
		"language":     h.db.GetUserLanguage(sess.UserID),
		"installed":    h.isInstalled(),
	}
}

// themeName limits a saved theme to a short key; the browser ignores unknown ones.
var themeName = regexp.MustCompile(`^[a-z0-9-]{0,32}$`)

// handleSetTheme saves the signed-in user's colour theme (PUT /api/me/theme).
func (h *Handler) handleSetTheme(w http.ResponseWriter, r *http.Request) {
	sess := h.session(r)
	if sess == nil {
		middleware.ErrorResponse(w, http.StatusUnauthorized, "not authenticated")
		return
	}
	var in struct {
		Theme string `json:"theme"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&in); err != nil || !themeName.MatchString(in.Theme) {
		middleware.ErrorResponse(w, http.StatusBadRequest, "invalid theme")
		return
	}
	if err := h.db.SetUserTheme(sess.UserID, in.Theme); err != nil {
		middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
		return
	}
	middleware.JSONResponse(w, http.StatusOK, map[string]string{"theme": in.Theme})
}

func (h *Handler) handleMe(w http.ResponseWriter, r *http.Request) {
	sess := h.session(r)
	if sess == nil {
		middleware.ErrorResponse(w, http.StatusUnauthorized, "not authenticated")
		return
	}
	middleware.JSONResponse(w, http.StatusOK, h.meInfo(sess))
}

func (h *Handler) handleLogout(w http.ResponseWriter, r *http.Request) {
	if cookie, err := r.Cookie("cmddy_session"); err == nil {
		_ = h.auth.Logout(cookie.Value)
	}
	http.SetCookie(w, &http.Cookie{Name: "cmddy_session", Value: "", Path: "/", HttpOnly: true, MaxAge: -1, SameSite: http.SameSiteStrictMode, Secure: isHTTPS(r)})
	middleware.JSONResponse(w, http.StatusOK, map[string]string{"status": "logged out"})
}

// ========== Dashboard ==========

func (h *Handler) handleStatus(w http.ResponseWriter, r *http.Request) {
	st := h.supervisor.Status()
	h.reconcilePending()
	pendingHosts := 0
	if hosts, err := h.db.ListHosts(); err == nil {
		for i := range hosts {
			if hosts[i].Pending && h.canViewHost(r, &hosts[i]) {
				pendingHosts++
			}
		}
	}
	gs, _ := h.db.GetGlobalSettings()
	st.PendingReload = gs != nil && gs.PendingReload
	hp, sp := h.generator.MainPorts()
	dhp, dsp := h.generator.DefaultPorts()
	middleware.JSONResponse(w, http.StatusOK, map[string]interface{}{
		"http_port":          hp,
		"https_port":         sp,
		"default_http_port":  dhp,
		"default_https_port": dsp,
		"opnsense":           h.opnsenseBrief(),
		"running":            st.Running,
		"pid":                st.PID,
		"started_at":         st.StartedAt,
		"uptime":             st.Uptime,
		"pending_reload":     st.PendingReload || pendingHosts > 0,
		"pending_hosts":      pendingHosts,
		"caddy_bin":          h.supervisor.CaddyBin(),
		"caddy_available":    h.CaddyAvailable(),
		"caddy_problem":      h.caddyProblem(),
		"supervisor":         h.supervisor.Info(),
		"server_time":        time.Now(),
		"tunnel":             h.tunnelBrief(),
		// The host editor greys out its own Force HTTPS when this is on.
		"global_force_https": gs != nil && gs.GlobalForceHTTPS,
	})
}

// opnsenseBrief says which web ports and which host are set in OPNsense: nil when none are.
func (h *Handler) opnsenseBrief() map[string]any {
	w := h.generator.OPNsense()
	if w == nil {
		return nil
	}
	return map[string]any{"addresses": w.GUI.Addresses, "gui_scheme": w.GUI.Scheme, "gui_port": w.GUI.Port}
}

// tunnelBrief is the sidebar's tunnel summary: nil while the tunnel is turned off.
func (h *Handler) tunnelBrief() map[string]any {
	if h.tunnel == nil || !h.db.GetTunnelSettings().Enabled {
		return nil
	}
	st := h.tunnel.Status()
	m := map[string]any{"state": st.State, "reconnects": st.Restarts}
	if st.State == "connected" && !st.Since.IsZero() {
		m["uptime_sec"] = int64(time.Since(st.Since).Seconds())
	}
	return m
}

func (h *Handler) handleMetrics(w http.ResponseWriter, r *http.Request) {
	metrics, err := h.metrics.Fetch()
	if err != nil {
		middleware.JSONResponse(w, http.StatusOK, map[string]interface{}{
			"error":               err.Error(),
			"total_requests":      0,
			"active_connections":  0,
			"in_flight_requests":  0,
			"total_bytes_read":    0,
			"total_bytes_written": 0,
			"per_service":         map[string]interface{}{},
		})
		return
	}
	middleware.JSONResponse(w, http.StatusOK, metrics)
}

func (h *Handler) handleProfiling(w http.ResponseWriter, r *http.Request) {
	middleware.JSONResponse(w, http.StatusOK, h.profiler.Fetch())
}

func (h *Handler) handleProfilingDownload(w http.ResponseWriter, r *http.Request) {
	typ := r.URL.Query().Get("type")
	if !caddy.ValidProfileType(typ) {
		middleware.ErrorResponse(w, http.StatusBadRequest, fmt.Sprintf("unsupported profile type %q", typ))
		return
	}
	secs, _ := strconv.Atoi(r.URL.Query().Get("seconds"))
	data, err := h.profiler.FetchRawProfile(typ, secs)
	if err != nil {
		middleware.ErrorResponse(w, http.StatusBadGateway, err.Error())
		return
	}
	h.auditLog(r, "profile_download", fmt.Sprintf("Downloaded Caddy %s profile", typ))
	sendDownload(w, fmt.Sprintf("caddy-%s-%s.pprof", typ, time.Now().Format("20060102-150405")), "application/octet-stream", data)
}

func (h *Handler) visibleHosts(r *http.Request) []models.Host {
	hosts, err := h.db.ListHosts()
	if err != nil {
		return nil
	}
	out := make([]models.Host, 0, len(hosts))
	for i := range hosts {
		if h.canViewHost(r, &hosts[i]) {
			out = append(out, hosts[i])
		}
	}
	return out
}

func (h *Handler) handleSiteStats(w http.ResponseWriter, r *http.Request) {
	stats := h.supervisor.SiteStats(h.visibleHosts(r))
	if stats == nil {
		stats = []models.SiteStats{}
	}
	middleware.JSONResponse(w, http.StatusOK, stats)
}

func (h *Handler) handleResetSiteStats(w http.ResponseWriter, r *http.Request) {
	h.supervisor.ResetSiteStats()
	h.auditLog(r, "stats_reset", "Per-site statistics reset")
	middleware.JSONResponse(w, http.StatusOK, map[string]string{"status": "reset"})
}

// ========== Caddy Control ==========

// applyConfig renders the Caddyfile and pushes it to Caddy (reload if running, else start).
// The previous Caddyfile is restored if Caddy rejects the new configuration.
func (h *Handler) applyConfig(start bool) (string, error) {
	h.applyMu.Lock()
	defer h.applyMu.Unlock()
	return h.applyConfigLocked(start)
}

// applyConfigLocked is applyConfig for callers that already hold applyMu.
func (h *Handler) applyConfigLocked(start bool) (string, error) {
	if err := h.geoIPProblem(); err != nil {
		return "", err
	}
	// Make sure every ban file referenced by the config exists before Caddy loads it.
	h.threat.Refresh()
	// Hostnames may have changed: attribute traffic to hosts with the new list.
	h.history.InvalidateHosts()
	content, err := h.generator.Render()
	if err != nil {
		return "", fmt.Errorf("failed to generate Caddyfile: %w", err)
	}
	// The configuration goes to Caddy through the admin API and is kept (encrypted) in the
	// database only; a failed apply puts the previous one back.
	prev, hadPrev := h.appliedText()
	h.recordApplied(content)
	restore := func() {
		if hadPrev {
			h.recordApplied(prev)
		}
	}

	if start {
		if out, verr := h.supervisor.Validate(content); verr != nil {
			restore()
			return out, fmt.Errorf("generated Caddyfile is invalid: %s", firstErrorLine(out, verr))
		}
		if err := h.supervisor.Start(); err != nil {
			restore()
			return "", err
		}
	} else {
		if err := h.supervisor.ReloadContent(content); err != nil {
			if !needsRestart(err) {
				restore()
				return "", err
			}
			// caddy-security with local accounts can't be reloaded in place: restart Caddy.
			if out, verr := h.supervisor.Validate(content); verr != nil {
				restore()
				return out, fmt.Errorf("generated Caddyfile is invalid: %s", firstErrorLine(out, verr))
			}
			if err := h.restartCaddy(); err != nil {
				restore()
				_ = h.restartCaddy()
				return "", fmt.Errorf("restart Caddy: %w", err)
			}
		}
	}
	_ = h.db.ClearAllPending()
	if err := h.db.RecordAppliedHosts(false); err != nil {
		log.Printf("recording applied hosts: %v", err)
	}
	h.localdns.AfterApply()
	if h.tunnel != nil {
		h.tunnel.HostsChanged()
	}
	return content, nil
}

// needsRestart reports reload errors that only a full restart gets past (caddy-security's
// local identity store refuses to be loaded twice by overlapping configs).
func needsRestart(err error) bool {
	return err != nil && strings.Contains(err.Error(), "already belongs to a security runtime")
}

// restartCaddy stops Caddy and starts it again with the applied configuration.
func (h *Handler) restartCaddy() error {
	_ = h.supervisor.Stop()
	_ = h.audit.LogSystem("caddy_restart", "Caddy restarted to load the new configuration (caddy-security local accounts can't be reloaded in place)")
	return h.supervisor.Start()
}

// reloadOrRestart loads the applied configuration again, restarting Caddy when a reload isn't possible.
func (h *Handler) reloadOrRestart() error {
	err := h.supervisor.Reload()
	if needsRestart(err) {
		return h.restartCaddy()
	}
	return err
}

// RestartPolicy reads the crash-restart settings from the database.
func (h *Handler) RestartPolicy() caddy.RestartPolicy {
	gs, err := h.db.GetGlobalSettings()
	if err != nil || gs == nil {
		return caddy.RestartPolicy{Enabled: true, MaxAttempts: 5, Delay: 5 * time.Second}
	}
	return caddy.RestartPolicy{
		Enabled:     gs.AutoRestartCaddy,
		MaxAttempts: gs.RestartMaxAttempts,
		Delay:       time.Duration(gs.RestartDelaySeconds) * time.Second,
	}
}

// CaddyMemLimit returns the GOMEMLIMIT value for Caddy ("" = no limit). A percentage is
// taken of the system's memory, in whole MiB.
func (h *Handler) CaddyMemLimit() string {
	gs, err := h.db.GetGlobalSettings()
	if err != nil || gs == nil || gs.CaddyMemLimit == "" {
		return ""
	}
	total, _ := sysinfo.TotalMemory()
	if mib := caddy.MemLimitMiB(gs.CaddyMemLimit, total); mib > 0 {
		return fmt.Sprintf("%dMiB", mib)
	}
	return ""
}

// AutoStart starts Caddy when CMDdy launches, if enabled in the settings.
// It runs the last applied Caddyfile so unapplied (pending) edits stay pending; when no
// Caddyfile exists yet, one is generated from the current configuration.
func (h *Handler) AutoStart() {
	gs, err := h.db.GetGlobalSettings()
	if err != nil || gs == nil || !gs.AutoStartCaddy {
		return
	}
	if h.supervisor.Status().Running {
		return
	}
	if !h.CaddyAvailable() {
		log.Printf("auto-start skipped: Caddy executable %q not found; build one in the Build Center", h.supervisor.CaddyBin())
		return
	}
	if _, ok := h.appliedText(); !ok {
		if _, err := h.applyConfig(true); err != nil {
			_ = h.audit.LogSystem("caddy_autostart_failed", err.Error())
			log.Printf("auto-start: %v", err)
		}
		return
	}
	if err := h.supervisor.Start(); err != nil {
		_ = h.audit.LogSystem("caddy_autostart_failed", err.Error())
		log.Printf("auto-start: %v", err)
		return
	}
	_ = h.audit.LogSystem("caddy_autostart", "Caddy started automatically with CMDdy")
}

func firstErrorLine(out string, err error) string {
	for _, l := range strings.Split(out, "\n") {
		var m map[string]interface{}
		if json.Unmarshal([]byte(l), &m) == nil {
			if lvl, _ := m["level"].(string); lvl == "error" || lvl == "fatal" {
				if msg, ok := m["error"].(string); ok {
					return msg
				}
				if msg, ok := m["msg"].(string); ok {
					return msg
				}
			}
			continue
		}
		if strings.TrimSpace(l) != "" {
			return strings.TrimSpace(l)
		}
	}
	return err.Error()
}

func (h *Handler) handleCaddyStart(w http.ResponseWriter, r *http.Request) {
	out, err := h.applyConfig(true)
	if err != nil {
		middleware.JSONResponse(w, http.StatusInternalServerError, map[string]string{"error": err.Error(), "output": out})
		return
	}
	h.auditLog(r, "caddy_start", "Caddy process started")
	_, _ = h.takeSnapshot(out, userName(r), "Applied (Caddy started)", true)
	middleware.JSONResponse(w, http.StatusOK, map[string]string{"status": "started"})
}

func (h *Handler) handleCaddyStop(w http.ResponseWriter, r *http.Request) {
	if err := h.supervisor.Stop(); err != nil {
		middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
		return
	}
	h.auditLog(r, "caddy_stop", "Caddy process stopped")
	middleware.JSONResponse(w, http.StatusOK, map[string]string{"status": "stopped"})
}

func (h *Handler) handleCaddyReload(w http.ResponseWriter, r *http.Request) {
	var req struct {
		AllowMissing bool `json:"allow_missing"`
	}
	_ = decodeJSON(r, &req)
	missing := h.generator.MissingPlugins()
	if len(missing) > 0 && !req.AllowMissing {
		// Some configured features need plugins this Caddy build doesn't have: let the
		// user build a matching Caddy, or apply with those features left out.
		middleware.JSONResponse(w, http.StatusConflict, map[string]interface{}{
			"error":   fmt.Sprintf("%d configured feature(s) need plugins that the selected Caddy build doesn't have", len(missing)),
			"code":    "missing_plugins",
			"missing": missing,
		})
		return
	}
	running := h.supervisor.Status().Running
	content, err := h.applyConfig(!running)
	if err != nil {
		h.notifier.Notify(notify.Event{Kind: models.NotifyApplyFailed, Key: "apply:" + err.Error(),
			Title: "Applying the Caddy config failed", Message: err.Error()})
		middleware.JSONResponse(w, http.StatusInternalServerError, map[string]string{"error": err.Error(), "output": content})
		return
	}
	action := "reloaded"
	if !running {
		action = "started"
	}
	note := ""
	if len(missing) > 0 {
		var names []string
		for _, m := range missing {
			names = append(names, m.Name)
		}
		note = "; left out because the Caddy build lacks their plugins: " + strings.Join(names, ", ")
	}
	h.auditLog(r, "caddy_reload", fmt.Sprintf("Caddy config applied (%s, %d bytes)%s", action, len(content), note))
	_, _ = h.takeSnapshot(content, userName(r), "Applied", true)
	middleware.JSONResponse(w, http.StatusOK, map[string]string{"status": action})
}

// handleMissingPlugins lists configured features the selected Caddy build can't provide
// (they are left out of the running configuration).
func (h *Handler) handleMissingPlugins(w http.ResponseWriter, r *http.Request) {
	missing := h.generator.MissingPlugins()
	if !h.auth.CanViewHost(h.session(r), "*") {
		// Where a feature is used can name hosts the user can't see.
		for i := range missing {
			missing[i].UsedBy = []string{}
		}
	}
	middleware.JSONResponse(w, http.StatusOK, map[string]interface{}{
		"missing":   missing,
		"caddy_bin": h.plugins.CaddyBin(),
	})
}

func (h *Handler) handleCaddyValidate(w http.ResponseWriter, r *http.Request) {
	content, err := h.generator.Render()
	if err != nil {
		middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
		return
	}
	out, verr := h.supervisor.Validate(content)
	resp := map[string]interface{}{"valid": verr == nil, "output": out}
	if verr != nil {
		resp["error"] = firstErrorLine(out, verr)
	}
	middleware.JSONResponse(w, http.StatusOK, resp)
}

func (h *Handler) handleCaddyLogs(w http.ResponseWriter, r *http.Request) {
	last := 200
	if v := r.URL.Query().Get("last"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 && n <= 10000 {
			last = n
		} else if err == nil && n > 10000 {
			last = 10000
		}
	}
	middleware.JSONResponse(w, http.StatusOK, h.supervisor.GetLogs(last))
}

func (h *Handler) handleCaddyLogStream(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		middleware.ErrorResponse(w, http.StatusInternalServerError, "streaming not supported")
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")

	subID := fmt.Sprintf("sse-%d", time.Now().UnixNano())
	ch := h.supervisor.Subscribe(subID)
	defer h.supervisor.Unsubscribe(subID)

	ping := time.NewTicker(25 * time.Second)
	defer ping.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case <-ping.C:
			fmt.Fprint(w, ": ping\n\n")
			flusher.Flush()
		case line, ok := <-ch:
			if !ok {
				return
			}
			data, _ := json.Marshal(line)
			fmt.Fprintf(w, "data: %s\n\n", data)
			flusher.Flush()
		}
	}
}

func (h *Handler) handleExportAll(w http.ResponseWriter, r *http.Request) {
	if !h.canViewAllHosts(r) {
		middleware.ErrorResponse(w, http.StatusForbidden, "exporting the full Caddyfile requires access to every host")
		return
	}
	content, err := h.generator.Render()
	if err != nil {
		middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
		return
	}
	what := "Exported full Caddyfile"
	// ?snippets=0 writes CMDdy's shared snippets out in every site block instead.
	if r.URL.Query().Get("snippets") == "0" {
		content = caddyfile.ExpandSnippets(content)
		what += " without snippets"
	}
	// Only an admin downloads the credentials (DNS tokens, API keys, hashes).
	if !h.isAdminReq(r) {
		content = caddyfile.Redact(content)
		what += " (credentials redacted)"
	}
	h.auditLog(r, "caddyfile_export", what)
	sendDownload(w, "Caddyfile", "text/plain; charset=utf-8", []byte(content))
}

// ========== Hosts ==========

type hostView struct {
	models.Host
	CanEdit bool `json:"can_edit"`
	// EditSections are the host sections this user may change (empty = all).
	EditSections []string          `json:"edit_sections,omitempty"`
	RouteCount   int               `json:"route_count"`
	Stats        *models.SiteStats `json:"stats,omitempty"`
	// Routes is a summary of the nested routes, only with ?routes=1 (Sites & Routes list).
	Routes []routeBrief `json:"routes,omitempty"`
	// RouteFeatures are the access features set by the host's enabled routes (keys as in
	// routeFeatures), for the host list's route badges and feature filter.
	RouteFeatures []string `json:"route_features,omitempty"`
	// Revertable: the host has unapplied changes and an applied version to go back to.
	Revertable bool `json:"revertable,omitempty"`
}

// routeFeatures lists the access features a set of routes turn on, each key once.
func routeFeatures(routes []models.Route) []string {
	out := []string{}
	seen := map[string]bool{}
	add := func(k string, on bool) {
		if on && !seen[k] {
			seen[k] = true
			out = append(out, k)
		}
	}
	for _, rt := range routes {
		if rt.Disabled {
			continue
		}
		add("forward_auth", rt.ForwardAuthID != nil)
		if m := rt.WAF.Mode; m == "detect" || m == "block" {
			add("waf", true)
		}
		a := rt.Access
		add("geoip", rt.ThreatOverride && a.GeoIPMode != "" && a.GeoIPMode != "none")
		if !rt.AccessOverride {
			continue
		}
		add("forward_auth", a.ForwardAuthID != nil)
		add("basic_auth", a.BasicAuthGroupID != nil)
		add("security_policy", a.SecurityPolicyID != nil)
		add("access_list", a.AccessListID != nil)
		add("rate_limit", a.RateLimit.Mode == "custom" || a.RateLimit.Mode == "both")
		add("lan_only", a.LANOnly)
		add("ip_list", a.IPMatchType != "" && a.IPMatchValues != "")
	}
	return out
}

// routeBrief is what the Sites & Routes list shows of a route (no access settings).
type routeBrief struct {
	ID            int64              `json:"id"`
	PathMatcher   string             `json:"path_matcher"`
	Type          string             `json:"type"`
	DestScheme    string             `json:"dest_scheme"`
	DestHost      string             `json:"dest_host"`
	DestPort      string             `json:"dest_port"`
	RootDir       string             `json:"root_dir"`
	BrowseEnabled bool               `json:"browse_enabled"`
	Upstreams     []models.Upstream  `json:"upstreams,omitempty"`
	LoadBalance   models.LoadBalance `json:"load_balance"`
	Notes         string             `json:"notes"`
	Disabled      bool               `json:"disabled"`
	AccessOwn     bool               `json:"access_override"`
}

func (h *Handler) handleListHosts(w http.ResponseWriter, r *http.Request) {
	hosts := h.visibleHosts(r)
	statsByID := map[int64]models.SiteStats{}
	for _, s := range h.supervisor.SiteStats(hosts) {
		statsByID[s.HostID] = s
	}
	sess := h.session(r)
	withRoutes := r.URL.Query().Get("routes") == "1"
	appliedIDs := h.db.AppliedHostIDs()
	out := make([]hostView, 0, len(hosts))
	for i := range hosts {
		v := hostView{Host: hosts[i], CanEdit: h.canEditHost(r, &hosts[i])}
		v.Revertable = v.CanEdit && hosts[i].Pending && appliedIDs[hosts[i].ID]
		if v.CanEdit && sess != nil && sess.Role != "admin" {
			v.EditSections = h.auth.HostSections(sess, hosts[i].SecurityTag)
		}
		if routes, err := h.db.ListRoutesByHost(hosts[i].ID); err == nil {
			v.RouteCount = len(routes)
			v.RouteFeatures = routeFeatures(routes)
			if withRoutes {
				for _, rt := range routes {
					v.Routes = append(v.Routes, routeBrief{ID: rt.ID, PathMatcher: rt.PathMatcher, Type: rt.Type, DestScheme: rt.DestScheme,
						DestHost: rt.DestHost, DestPort: rt.DestPort, RootDir: rt.RootDir, BrowseEnabled: rt.BrowseEnabled, Upstreams: rt.Upstreams,
						LoadBalance: rt.LoadBalance, Notes: rt.Notes, Disabled: rt.Disabled, AccessOwn: rt.AccessOverride})
				}
			}
		}
		if s, ok := statsByID[hosts[i].ID]; ok {
			sc := s
			v.Stats = &sc
		}
		out = append(out, v)
	}
	middleware.JSONResponse(w, http.StatusOK, out)
}

// normalizeHost fills defaults and trims fields before saving.
func normalizeHost(host *models.Host) error {
	host.Name = strings.TrimSpace(host.Name)
	// Multi-value fields are stored one entry per line (commas are still accepted on input).
	host.Hostnames = models.JoinLines(models.SplitList(host.Hostnames))
	host.SecurityTag = models.JoinLines(models.SplitTags(host.SecurityTag))
	if err := host.WAF.Validate(false); err != nil {
		return err
	}
	if err := normalizeMaintenance(&host.Maintenance); err != nil {
		return err
	}
	if err := host.ClientAuth.Normalize(host.Type); err != nil {
		return err
	}
	host.StatusPage.Normalize()
	if host.StatsAPI.Mode != "custom" && host.StatsAPI.Mode != "off" {
		host.StatsAPI.Mode = ""
	}
	var sapiTypes []string
	for _, t := range host.StatsAPI.Types {
		for _, ok := range models.HostStatsTypes {
			if t == ok {
				sapiTypes = append(sapiTypes, t)
				break
			}
		}
	}
	host.StatsAPI.Types = sapiTypes
	if host.StatsAPI.Mode != "custom" {
		host.StatsAPI.Types = nil
	}
	host.AuthBypassPaths = models.JoinLines(strings.Fields(strings.ReplaceAll(host.AuthBypassPaths, ",", " ")))
	host.IPMatchValues = models.JoinLines(strings.Fields(strings.ReplaceAll(host.IPMatchValues, ",", " ")))
	host.GeoIPCountries = strings.Join(models.SplitList(strings.ToUpper(host.GeoIPCountries)), ",")
	switch m := strings.ToLower(strings.TrimSpace(host.GeoIPMode)); m {
	case "", "inherit":
		host.GeoIPMode = ""
	case "none", "whitelist", "blacklist":
		host.GeoIPMode = m
	case "allow":
		host.GeoIPMode = "whitelist"
	case "deny":
		host.GeoIPMode = "blacklist"
	default:
		return fmt.Errorf("unknown GeoIP mode %q: use inherit, none, whitelist or blacklist", host.GeoIPMode)
	}
	if host.Name == "" {
		return fmt.Errorf("name is required")
	}
	if err := validateHostText(host); err != nil {
		return err
	}
	// One sign-in method per host: forward auth, then caddy-security, then basic auth.
	if host.AccessListID != nil && *host.AccessListID <= 0 {
		host.AccessListID = nil
	}
	if host.SecurityPolicyID != nil && *host.SecurityPolicyID <= 0 {
		host.SecurityPolicyID = nil
	}
	if host.ForwardAuthID != nil && *host.ForwardAuthID > 0 {
		host.SecurityPolicyID = nil
	}
	switch host.RateLimit.Mode {
	case "", "off", "global", "custom", "both":
	default:
		host.RateLimit.Mode = ""
	}
	if zs, err := normalizeZones(host.RateLimit.Zones); err != nil {
		return err
	} else {
		host.RateLimit.Zones = zs
	}
	switch host.RequestLog.Mode {
	case "", "off", "custom":
	default:
		host.RequestLog.Mode = ""
	}
	switch host.Type {
	case "reverse_proxy", "static", models.TypeRedirect, "custom", "l4", models.HostTypeStatus, models.HostTypePortal:
	case "":
		host.Type = "reverse_proxy"
	default:
		return fmt.Errorf("invalid host type %q", host.Type)
	}
	if host.DestScheme == "" {
		host.DestScheme = "http"
	}
	if host.TLSMode == "" {
		host.TLSMode = "global"
	}
	if host.TLSMode == "custom" && (strings.TrimSpace(host.TLSCertFile) == "" || strings.TrimSpace(host.TLSKeyFile) == "") {
		return fmt.Errorf("custom TLS mode requires certificate and key file paths")
	}
	if host.TLSProtocols != "default" && !slices.Contains(models.TLSProtocolOptions, host.TLSProtocols) {
		return fmt.Errorf("invalid TLS versions %q", host.TLSProtocols)
	}
	if !slices.Contains([]string{"", "on", "off"}, host.CrowdSecMode) {
		return fmt.Errorf("invalid CrowdSec setting %q (inherit, on or off)", host.CrowdSecMode)
	}
	if host.Type == "l4" {
		host.AppSecMode = "" // AppSec inspects HTTP requests
	}
	if !slices.Contains([]string{"", "on", "off"}, host.AppSecMode) {
		return fmt.Errorf("invalid AppSec setting %q (inherit, on or off)", host.AppSecMode)
	}
	if !slices.Contains([]string{"", "on", "monitor", "off"}, host.Fail2BanMode) {
		return fmt.Errorf("invalid fail2ban setting %q (inherit, on, monitor or off)", host.Fail2BanMode)
	}
	if !slices.Contains([]string{"", "on", "off"}, host.TLSOnDemand) {
		return fmt.Errorf("invalid on-demand TLS setting %q (inherit, on or off)", host.TLSOnDemand)
	}
	if host.Type == "l4" {
		if host.L4Protocol == "" {
			host.L4Protocol = "tcp"
		}
		if host.L4Matcher == "" {
			host.L4Matcher = "any"
		}
		// HTTP-only features do not apply to L4 hosts.
		host.ForwardAuthID = nil
		host.BasicAuthGroupID = nil
		host.ForceHTTPS = false
		host.HSTSEnabled = false
		host.Fail2BanMode = "" // fail2ban is an HTTP matcher only
	}
	if host.ForwardAuthID != nil && *host.ForwardAuthID <= 0 {
		host.ForwardAuthID = nil
	}
	if host.BasicAuthGroupID != nil && *host.BasicAuthGroupID <= 0 {
		host.BasicAuthGroupID = nil
	}
	if host.ForwardAuthID != nil {
		// Basic auth is only offered when forward auth is disabled.
		host.BasicAuthGroupID = nil
	}
	switch host.IPMatchType {
	case "", "remote_ip", "remote_ip_list":
	default:
		return fmt.Errorf("invalid ip_match_type %q", host.IPMatchType)
	}
	if host.Color != "" && !strings.HasPrefix(host.Color, "#") {
		host.Color = "#" + host.Color
	}
	var err error
	if host.Threat.IgnoreIPs, err = validList("fail2ban whitelist", host.Threat.IgnoreIPs); err != nil {
		return err
	}
	if host.Threat.CrowdSecIgnoreIPs, err = validList("CrowdSec whitelist", host.Threat.CrowdSecIgnoreIPs); err != nil {
		return err
	}
	if err := validateHostHealth(&host.Health, models.HealthKind(host)); err != nil {
		return err
	}
	if host.Threat.OverridePolicy {
		if err := validPolicy(&host.Threat.Policy); err != nil {
			return err
		}
	}
	return nil
}

// normalizeEndpoints derives the port and upstream fields from the editor's tables.
func (h *Handler) normalizeEndpoints(host *models.Host) error {
	hp, sp := h.generator.MainPorts()
	return host.NormalizeEndpoints(strconv.Itoa(hp), strconv.Itoa(sp))
}

func (h *Handler) handleCreateHost(w http.ResponseWriter, r *http.Request) {
	host := models.Host{Enabled: true, Port80: true, Port443: true, DestScheme: "http", TLSMode: "global",
		ProxyHeaders: DefaultProxyHeaders()}
	// New hosts skip upstream certificate checks unless the request says otherwise:
	// self-signed upstream certificates are the common case on a LAN.
	host.ProxyHeaders.TLSInsecureSkipVerify = true
	if err := decodeJSON(r, &host); err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if err := h.normalizeEndpoints(&host); err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := firstErr(normalizeHost(&host), h.checkHostRefs(&host)); err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := h.codeChangeErr(r, "", host.CustomConfig); err != nil {
		middleware.ErrorResponse(w, http.StatusForbidden, err.Error())
		return
	}
	if host.Type == models.HostTypeStatus {
		middleware.ErrorResponse(w, http.StatusBadRequest, "the status page host is created by enabling Monitoring & Alerts > Status Page")
		return
	}
	if host.Type == models.HostTypePortal {
		middleware.ErrorResponse(w, http.StatusBadRequest, "a sign-in portal's host is created by adding the portal under Access Control > Sign-in portals")
		return
	}
	if !h.canEditHost(r, &host) {
		middleware.ErrorResponse(w, http.StatusForbidden, "you cannot create hosts with this security tag")
		return
	}
	if err := h.l4SharedPortError(&host, nil); err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, err.Error())
		return
	}
	if host.SortOrder == 0 {
		if hosts, err := h.db.ListHosts(); err == nil {
			for _, x := range hosts {
				if x.SortOrder >= host.SortOrder {
					host.SortOrder = x.SortOrder + 1
				}
			}
		}
	}
	id, err := h.db.CreateHost(&host)
	if err != nil {
		middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
		return
	}
	created, _ := h.db.GetHost(id)
	if created == nil {
		host.ID = id
		created = &host
	}
	h.auditLog(r, "host_create", fmt.Sprintf("Created host: %s (%s)", host.Name, host.Hostnames))
	middleware.JSONResponse(w, http.StatusCreated, created)
}

func (h *Handler) handleGetHost(w http.ResponseWriter, r *http.Request) {
	id, err := h.parseID(r)
	if err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, "invalid id")
		return
	}
	host, ok := h.loadHostForView(w, r, id)
	if !ok {
		return
	}
	middleware.JSONResponse(w, http.StatusOK, hostView{Host: *host, CanEdit: h.canEditHost(r, host), EditSections: h.auth.HostSections(h.session(r), host.SecurityTag)})
}

func (h *Handler) handleUpdateHost(w http.ResponseWriter, r *http.Request) {
	id, err := h.parseID(r)
	if err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, "invalid id")
		return
	}
	existing, ok := h.loadHostForEdit(w, r, id)
	if !ok {
		return
	}
	// Decode onto a copy of the stored host so fields omitted by the client keep their values.
	updated := *existing
	body, err := io.ReadAll(http.MaxBytesReader(nil, r.Body, 4<<20))
	if err != nil || json.Unmarshal(body, &updated) != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, "invalid request body")
		return
	}
	// A client that sets the port or upstream fields directly (the API, older pages)
	// replaces the stored tables instead of being overridden by them.
	var keys map[string]json.RawMessage
	_ = json.Unmarshal(body, &keys)
	_, hasL := keys["listeners"]
	_, hasU := keys["upstreams"]
	if !hasL && (keys["port_80"] != nil || keys["port_443"] != nil || keys["custom_ports"] != nil) {
		updated.Listeners = nil
	}
	if !hasU && (keys["dest_host"] != nil || keys["dest_port"] != nil || keys["dest_scheme"] != nil) {
		updated.Upstreams = nil
	}
	updated.ID = id
	if (existing.Type != updated.Type) && (models.LinkedHostType(existing.Type) || models.LinkedHostType(updated.Type)) {
		middleware.ErrorResponse(w, http.StatusBadRequest, "status page and sign-in portal hosts keep their type; other hosts can't become one")
		return
	}
	if err := h.normalizeEndpoints(&updated); err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := firstErr(normalizeHost(&updated), h.checkHostRefs(&updated)); err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := h.codeChangeErr(r, existing.CustomConfig, updated.CustomConfig); err != nil {
		middleware.ErrorResponse(w, http.StatusForbidden, err.Error())
		return
	}
	if secs := h.auth.HostSections(h.session(r), existing.SecurityTag); len(secs) > 0 {
		// Only some sections may be changed: everything else keeps its stored value.
		limitHostUpdate(existing, &updated, secs)
	}
	if !h.canEditHost(r, &updated) {
		middleware.ErrorResponse(w, http.StatusForbidden, "you cannot assign this security tag")
		return
	}
	if rs, err := h.db.ListRoutesByHost(id); err == nil {
		if err := h.l4SharedPortError(&updated, rs); err != nil {
			middleware.ErrorResponse(w, http.StatusBadRequest, err.Error())
			return
		}
	}
	if err := h.db.UpdateHost(&updated); err != nil {
		middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
		return
	}
	h.auditLog(r, "host_update", fmt.Sprintf("Updated host: %s", updated.Name))
	if updated.Type == models.HostTypeStatus {
		h.syncStatusFromHosts()
	}
	if updated.Type == models.HostTypePortal {
		h.syncPortalFromHost(&updated)
	}
	saved, _ := h.db.GetHost(id)
	if saved == nil {
		saved = &updated
	}
	middleware.JSONResponse(w, http.StatusOK, hostView{Host: *saved, CanEdit: h.canEditHost(r, saved), EditSections: h.auth.HostSections(h.session(r), saved.SecurityTag)})
}

func (h *Handler) handleDeleteHost(w http.ResponseWriter, r *http.Request) {
	id, err := h.parseID(r)
	if err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, "invalid id")
		return
	}
	host, ok := h.loadHostSection(w, r, id, "*")
	if !ok {
		return
	}
	if host.Type == models.HostTypePortal {
		middleware.ErrorResponse(w, http.StatusBadRequest, errPortalHostDelete.Error())
		return
	}
	if err := h.db.DeleteHost(id); err != nil {
		middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
		return
	}
	h.auditLog(r, "host_delete", fmt.Sprintf("Deleted host: %s (id %d)", host.Name, id))
	if host.Type == models.HostTypeStatus {
		h.syncStatusFromHosts()
	}
	middleware.JSONResponse(w, http.StatusOK, map[string]string{"status": "deleted"})
}

// POST /api/hosts/{id}/revert: undo a host's unapplied changes (it and its routes go back
// to how they were last applied).
func (h *Handler) handleRevertHost(w http.ResponseWriter, r *http.Request) {
	id, err := h.parseID(r)
	if err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, "invalid id")
		return
	}
	host, ok := h.loadHostSection(w, r, id, "*")
	if !ok {
		return
	}
	reverted, err := h.db.RevertHost(id)
	if errors.Is(err, database.ErrNotApplied) {
		middleware.ErrorResponse(w, http.StatusBadRequest, err.Error())
		return
	}
	if err != nil {
		middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
		return
	}
	if !h.hasPendingChanges() {
		_ = h.db.SetPendingReload(false)
	}
	h.health.Invalidate()
	if host.Type == models.HostTypeStatus {
		h.syncStatusFromHosts()
	}
	if host.Type == models.HostTypePortal {
		if hh, err := h.db.GetHost(host.ID); err == nil && hh != nil {
			h.syncPortalFromHost(hh)
		}
	}
	h.auditLog(r, "host_revert", fmt.Sprintf("Reverted unapplied changes of host %s", host.Name))
	middleware.JSONResponse(w, http.StatusOK, reverted)
}

func (h *Handler) handleDuplicateHost(w http.ResponseWriter, r *http.Request) {
	id, err := h.parseID(r)
	if err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, "invalid id")
		return
	}
	src, ok := h.loadHostSection(w, r, id, "*")
	if !ok {
		return
	}
	if models.LinkedHostType(src.Type) {
		middleware.ErrorResponse(w, http.StatusBadRequest, "status page and sign-in portal hosts can't be duplicated")
		return
	}
	cp := *src
	cp.ID = 0
	cp.Name = src.Name + " (copy)"
	cp.Enabled = false // avoid duplicate site addresses until edited
	cp.SortOrder = src.SortOrder + 1
	newID, err := h.db.CreateHost(&cp)
	if err != nil {
		middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
		return
	}
	if routes, err := h.db.ListRoutesByHost(id); err == nil {
		for _, rt := range routes {
			rt.ID = 0
			rt.HostID = newID
			_, _ = h.db.CreateRoute(&rt)
		}
	}
	// Place the copy right after the source.
	if hosts, err := h.db.ListHosts(); err == nil {
		var ids []int64
		for _, x := range hosts {
			if x.ID == newID {
				continue
			}
			ids = append(ids, x.ID)
			if x.ID == id {
				ids = append(ids, newID)
			}
		}
		_ = h.db.ReorderHosts(ids)
	}
	h.auditLog(r, "host_duplicate", fmt.Sprintf("Duplicated host %s", src.Name))
	created, _ := h.db.GetHost(newID)
	middleware.JSONResponse(w, http.StatusCreated, created)
}

func (h *Handler) handleReorderHosts(w http.ResponseWriter, r *http.Request) {
	var req struct {
		IDs []int64 `json:"ids"`
	}
	if err := decodeJSON(r, &req); err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, "invalid request body")
		return
	}
	all, err := h.db.ListHosts()
	if err != nil {
		middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
		return
	}
	// Only hosts the user can edit may move; their new order fills the slots they occupied,
	// so hosts the user cannot see keep their positions.
	byID := map[int64]*models.Host{}
	for i := range all {
		byID[all[i].ID] = &all[i]
	}
	requested := map[int64]bool{}
	var moving []int64
	for _, id := range req.IDs {
		hst, ok := byID[id]
		if !ok || requested[id] {
			continue
		}
		if !h.canEditHost(r, hst) {
			middleware.ErrorResponse(w, http.StatusForbidden, fmt.Sprintf("no edit permission for host %q", hst.Name))
			return
		}
		requested[id] = true
		moving = append(moving, id)
	}
	final := make([]int64, 0, len(all))
	next := 0
	for _, hst := range all {
		if requested[hst.ID] {
			final = append(final, moving[next])
			next++
		} else {
			final = append(final, hst.ID)
		}
	}
	if err := h.db.ReorderHosts(final); err != nil {
		middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
		return
	}
	h.auditLog(r, "hosts_reorder", "Reordered hosts")
	middleware.JSONResponse(w, http.StatusOK, map[string]string{"status": "reordered"})
}

func (h *Handler) handleHostPreview(w http.ResponseWriter, r *http.Request) {
	id, err := h.parseID(r)
	if err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, "invalid id")
		return
	}
	if _, ok := h.loadHostForView(w, r, id); !ok {
		return
	}
	preview, err := h.generator.GenerateHostPreview(id)
	if err != nil {
		middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
		return
	}
	if !h.isAdminReq(r) {
		preview = caddyfile.Redact(preview)
	}
	middleware.JSONResponse(w, http.StatusOK, map[string]string{"preview": preview})
}

func (h *Handler) handleHostExport(w http.ResponseWriter, r *http.Request) {
	id, err := h.parseID(r)
	if err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, "invalid id")
		return
	}
	host, ok := h.loadHostForView(w, r, id)
	if !ok {
		return
	}
	preview, err := h.generator.GenerateHostPreview(id)
	if err != nil {
		middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
		return
	}
	// A single host's file is meant to be read: everything sits in its own block.
	preview = caddyfile.ExpandSnippets(preview)
	if !h.isAdminReq(r) {
		preview = caddyfile.Redact(preview)
	}
	h.auditLog(r, "host_export", fmt.Sprintf("Exported Caddyfile for host %s", host.Name))
	sendDownload(w, slugify(host.Name)+".Caddyfile", "text/plain; charset=utf-8", []byte(preview))
}

func (h *Handler) handleHostLines(w http.ResponseWriter, r *http.Request) {
	id, err := h.parseID(r)
	if err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, "invalid id")
		return
	}
	if _, ok := h.loadHostForView(w, r, id); !ok {
		return
	}
	lines, err := h.generator.GetLineMap(id)
	if err != nil {
		middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
		return
	}
	if lines == nil {
		lines = []caddyfile.ConfigLine{}
	}
	middleware.JSONResponse(w, http.StatusOK, lines)
}

func (h *Handler) handleListCustomBlocks(w http.ResponseWriter, r *http.Request) {
	id, err := h.parseID(r)
	if err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, "invalid id")
		return
	}
	if _, ok := h.loadHostForView(w, r, id); !ok {
		return
	}
	blocks, err := h.db.GetCustomBlocksByHost(id)
	if err != nil {
		middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
		return
	}
	if blocks == nil {
		blocks = []models.CustomBlock{}
	}
	middleware.JSONResponse(w, http.StatusOK, blocks)
}

// ========== Routes ==========

func (h *Handler) handleListRoutes(w http.ResponseWriter, r *http.Request) {
	id, err := h.parseID(r)
	if err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, "invalid id")
		return
	}
	if _, ok := h.loadHostForView(w, r, id); !ok {
		return
	}
	routes, err := h.db.ListRoutesByHost(id)
	if err != nil {
		middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
		return
	}
	if routes == nil {
		routes = []models.Route{}
	}
	middleware.JSONResponse(w, http.StatusOK, routes)
}

func (h *Handler) handleCreateRoute(w http.ResponseWriter, r *http.Request) {
	hostID, err := h.parseID(r)
	if err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, "invalid host id")
		return
	}
	host, ok := h.loadHostSection(w, r, hostID, "routes")
	if !ok {
		return
	}
	route := models.Route{DestScheme: "http", Type: "reverse_proxy", ProxyHeaders: DefaultProxyHeaders()}
	if host.Type == "l4" {
		route.Type = "l4"
		route.L4Matcher = "any"
	}
	if err := decodeJSON(r, &route); err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, "invalid request body")
		return
	}
	route.HostID = hostID
	if err := firstErr(validateRouteText(&route), h.checkRouteRefs(&route)); err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := normalizeRouteAccess(&route); err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := route.WAF.Validate(false); err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := h.codeChangeErr(r, "", route.CustomConfig); err != nil {
		middleware.ErrorResponse(w, http.StatusForbidden, err.Error())
		return
	}
	if !h.hasHostSection(r, host, "access") && (route.AccessOverride || route.ThreatOverride || len(route.CustomConfig) > 0 || route.OwnWAF()) {
		middleware.ErrorResponse(w, http.StatusForbidden, "you do not have permission to change the access control or custom code of this host's routes")
		return
	}
	if err := h.l4SharedPortError(host, h.routesWith(hostID, &route)); err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, err.Error())
		return
	}
	if existing, err := h.db.ListRoutesByHost(hostID); err == nil {
		for _, x := range existing {
			if x.SortOrder >= route.SortOrder {
				route.SortOrder = x.SortOrder + 1
			}
		}
	}
	id, err := h.db.CreateRoute(&route)
	if err != nil {
		middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
		return
	}
	route.ID = id
	h.auditLog(r, "route_create", fmt.Sprintf("Created route %s for host %s", route.PathMatcher, host.Name))
	middleware.JSONResponse(w, http.StatusCreated, route)
}

func (h *Handler) handleReorderRoutes(w http.ResponseWriter, r *http.Request) {
	hostID, err := h.parseID(r)
	if err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, "invalid host id")
		return
	}
	if _, ok := h.loadHostSection(w, r, hostID, "routes"); !ok {
		return
	}
	var req struct {
		IDs []int64 `json:"ids"`
	}
	if err := decodeJSON(r, &req); err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if err := h.db.ReorderRoutes(hostID, req.IDs); err != nil {
		middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
		return
	}
	h.auditLog(r, "routes_reorder", fmt.Sprintf("Reordered routes for host %d", hostID))
	middleware.JSONResponse(w, http.StatusOK, map[string]string{"status": "reordered"})
}

func (h *Handler) loadRouteForEdit(w http.ResponseWriter, r *http.Request) (*models.Route, bool) {
	id, err := h.parseID(r)
	if err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, "invalid id")
		return nil, false
	}
	route, err := h.db.GetRoute(id)
	if err != nil {
		middleware.ErrorResponse(w, http.StatusNotFound, "route not found")
		return nil, false
	}
	if _, ok := h.loadHostSection(w, r, route.HostID, "routes"); !ok {
		return nil, false
	}
	return route, true
}

func (h *Handler) handleGetRoute(w http.ResponseWriter, r *http.Request) {
	id, err := h.parseID(r)
	if err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, "invalid id")
		return
	}
	route, err := h.db.GetRoute(id)
	if err != nil {
		middleware.ErrorResponse(w, http.StatusNotFound, "route not found")
		return
	}
	if _, ok := h.loadHostForView(w, r, route.HostID); !ok {
		return
	}
	middleware.JSONResponse(w, http.StatusOK, route)
}

func (h *Handler) handleUpdateRoute(w http.ResponseWriter, r *http.Request) {
	existing, ok := h.loadRouteForEdit(w, r)
	if !ok {
		return
	}
	updated := *existing
	if err := decodeJSON(r, &updated); err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, "invalid request body")
		return
	}
	updated.ID = existing.ID
	updated.HostID = existing.HostID // routes cannot be moved between hosts
	if err := firstErr(validateRouteText(&updated), h.checkRouteRefs(&updated)); err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := normalizeRouteAccess(&updated); err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := updated.WAF.Validate(false); err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := h.codeChangeErr(r, existing.CustomConfig, updated.CustomConfig); err != nil {
		middleware.ErrorResponse(w, http.StatusForbidden, err.Error())
		return
	}
	if host, err := h.db.GetHost(existing.HostID); err == nil && !h.hasHostSection(r, host, "access") {
		// Route access control and custom code belong to the Access Control section.
		ob, _ := json.Marshal(struct {
			O bool
			T bool
			A models.RouteAccess
			C string
			W models.WAFSettings
		}{existing.AccessOverride, existing.ThreatOverride, existing.Access, existing.CustomConfig, existing.WAF})
		nb, _ := json.Marshal(struct {
			O bool
			T bool
			A models.RouteAccess
			C string
			W models.WAFSettings
		}{updated.AccessOverride, updated.ThreatOverride, updated.Access, updated.CustomConfig, updated.WAF})
		if string(ob) != string(nb) {
			middleware.ErrorResponse(w, http.StatusForbidden, "you do not have permission to change the access control or custom code of this host's routes")
			return
		}
	}
	if host, err := h.db.GetHost(existing.HostID); err == nil {
		if err := h.l4SharedPortError(host, h.routesWith(host.ID, &updated)); err != nil {
			middleware.ErrorResponse(w, http.StatusBadRequest, err.Error())
			return
		}
	}
	if err := h.db.UpdateRoute(&updated); err != nil {
		middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
		return
	}
	h.auditLog(r, "route_update", fmt.Sprintf("Updated route %s", updated.PathMatcher))
	middleware.JSONResponse(w, http.StatusOK, updated)
}

func (h *Handler) handleDeleteRoute(w http.ResponseWriter, r *http.Request) {
	route, ok := h.loadRouteForEdit(w, r)
	if !ok {
		return
	}
	_ = h.db.DeleteRouteCustomBlocks(route.ID)
	if err := h.db.DeleteRoute(route.ID); err != nil {
		middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
		return
	}
	h.auditLog(r, "route_delete", fmt.Sprintf("Deleted route %s (id %d)", route.PathMatcher, route.ID))
	middleware.JSONResponse(w, http.StatusOK, map[string]string{"status": "deleted"})
}

// ========== Custom Blocks ==========

// anchorOK limits custom block anchors to characters that are safe in a Caddyfile comment.
func anchorOK(s string) bool {
	if len(s) > 80 {
		return false
	}
	for _, c := range s {
		if !(c == '_' || c == '-' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9') {
			return false
		}
	}
	return true
}

// checkCustomBlock: custom code only goes inside the host's own block, and must keep its
// braces and quotes balanced so it can't close the host block and add another site.
// Route code (routeID set) goes only inside that route's handle block, with the same checks.
func (h *Handler) checkCustomBlock(hostID int64, routeID *int64, idx int, content string) error {
	if strings.TrimSpace(content) == "" {
		return fmt.Errorf("custom code is empty")
	}
	if err := caddyfile.CheckSnippet(content); err != nil {
		return fmt.Errorf("custom code: %v", err)
	}
	if err := h.checkCode(content); err != nil {
		return err
	}
	if routeID != nil {
		rt, err := h.db.GetRoute(*routeID)
		if err != nil || rt.HostID != hostID {
			return fmt.Errorf("route not found on this host")
		}
		if !h.generator.RouteInsertAllowed(*routeID, idx) {
			return fmt.Errorf("route code can only be added inside the route's own block")
		}
		return nil
	}
	if !h.generator.CustomInsertAllowed(hostID, idx) {
		return fmt.Errorf("custom code can only be added inside the host's own block, outside its routes (route code goes in the route's Advanced (Code) tab)")
	}
	return nil
}

// GET /api/routes/{id}/lines: the route's block and its own custom code.
func (h *Handler) handleRouteLines(w http.ResponseWriter, r *http.Request) {
	id, err := h.parseID(r)
	if err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, "invalid id")
		return
	}
	rt, err := h.db.GetRoute(id)
	if err != nil {
		middleware.ErrorResponse(w, http.StatusNotFound, "route not found")
		return
	}
	if _, ok := h.loadHostForView(w, r, rt.HostID); !ok {
		return
	}
	lines, err := h.generator.GetRouteLineMap(id)
	if err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, err.Error())
		return
	}
	if !h.isAdminReq(r) {
		for i := range lines {
			lines[i].Content = caddyfile.Redact(lines[i].Content)
		}
	}
	middleware.JSONResponse(w, http.StatusOK, lines)
}

func (h *Handler) handleCreateCustomBlock(w http.ResponseWriter, r *http.Request) {
	var cb models.CustomBlock
	if err := decodeJSON(r, &cb); err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if _, ok := h.loadCodeSection(w, r, cb.HostID, cb.RouteID); !ok {
		return
	}
	// The anchor is written into the Caddyfile as a comment: only a generated one is used.
	cb.AnchorRef = fmt.Sprintf("cb_%d_%d", cb.HostID, time.Now().UnixNano())
	if err := h.checkCustomBlock(cb.HostID, cb.RouteID, cb.LineIndex, cb.Content); err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, err.Error())
		return
	}
	id, err := h.db.CreateCustomBlock(&cb)
	if err != nil {
		middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
		return
	}
	_ = h.db.MarkHostPending(cb.HostID)
	cb.ID = id
	h.auditLog(r, "custom_block_create", fmt.Sprintf("Created custom block for host %d at line %d", cb.HostID, cb.LineIndex))
	middleware.JSONResponse(w, http.StatusCreated, cb)
}

func (h *Handler) handleUpdateCustomBlock(w http.ResponseWriter, r *http.Request) {
	id, err := h.parseID(r)
	if err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, "invalid id")
		return
	}
	existing, err := h.db.GetCustomBlock(id)
	if err != nil {
		middleware.ErrorResponse(w, http.StatusNotFound, "custom block not found")
		return
	}
	if _, ok := h.loadCodeSection(w, r, existing.HostID, existing.RouteID); !ok {
		return
	}
	var req struct {
		AnchorRef *string `json:"anchor_ref"`
		LineIndex *int    `json:"line_index"`
		Content   *string `json:"content"`
	}
	if err := decodeJSON(r, &req); err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if req.AnchorRef != nil && *req.AnchorRef != "" {
		if !anchorOK(*req.AnchorRef) {
			middleware.ErrorResponse(w, http.StatusBadRequest, "anchor_ref may only use letters, digits, _ and -")
			return
		}
		existing.AnchorRef = *req.AnchorRef
	}
	if req.LineIndex != nil {
		existing.LineIndex = *req.LineIndex
	}
	if req.Content != nil {
		existing.Content = *req.Content
	}
	if err := h.checkCustomBlock(existing.HostID, existing.RouteID, existing.LineIndex, existing.Content); err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := h.db.UpdateCustomBlock(existing); err != nil {
		middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
		return
	}
	_ = h.db.MarkHostPending(existing.HostID)
	h.auditLog(r, "custom_block_update", fmt.Sprintf("Updated custom block %d", id))
	middleware.JSONResponse(w, http.StatusOK, existing)
}

func (h *Handler) handleDeleteCustomBlock(w http.ResponseWriter, r *http.Request) {
	id, err := h.parseID(r)
	if err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, "invalid id")
		return
	}
	existing, err := h.db.GetCustomBlock(id)
	if err != nil {
		middleware.ErrorResponse(w, http.StatusNotFound, "custom block not found")
		return
	}
	if _, ok := h.loadCodeSection(w, r, existing.HostID, existing.RouteID); !ok {
		return
	}
	if err := h.db.DeleteCustomBlock(id); err != nil {
		middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
		return
	}
	_ = h.db.MarkHostPending(existing.HostID)
	h.auditLog(r, "custom_block_delete", fmt.Sprintf("Deleted custom block %d", id))
	middleware.JSONResponse(w, http.StatusOK, map[string]string{"status": "deleted"})
}

// ========== Users ==========

type userRequest struct {
	Username    string                   `json:"username"`
	Password    string                   `json:"password"`
	Role        string                   `json:"role"`
	Permissions *[]models.UserPermission `json:"permissions"`
	Access      *models.UserAccess       `json:"access"`
}

func (h *Handler) handleListUsers(w http.ResponseWriter, r *http.Request) {
	users, err := h.auth.ListUsers()
	if err != nil {
		middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
		return
	}
	if users == nil {
		users = []models.User{}
	}
	middleware.JSONResponse(w, http.StatusOK, users)
}

func (h *Handler) handleCreateUser(w http.ResponseWriter, r *http.Request) {
	var req userRequest
	if err := decodeJSON(r, &req); err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, "invalid request body")
		return
	}
	var perms []models.UserPermission
	if req.Permissions != nil {
		perms = *req.Permissions
	}
	if err := h.auth.CreateUser(strings.TrimSpace(req.Username), req.Password, req.Role, perms); err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, err.Error())
		return
	}
	if req.Access != nil {
		if u, err := h.db.GetUserByUsername(strings.TrimSpace(req.Username)); err == nil {
			_ = h.db.SaveUserAccess(u.ID, *req.Access)
		}
	}
	h.auditLog(r, "user_create", fmt.Sprintf("Created user: %s (role: %s, %d tag permissions)", req.Username, req.Role, len(perms)))
	middleware.JSONResponse(w, http.StatusCreated, map[string]string{"status": "created"})
}

func (h *Handler) handleUpdateUser(w http.ResponseWriter, r *http.Request) {
	id, err := h.parseID(r)
	if err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, "invalid id")
		return
	}
	var req userRequest
	if err := decodeJSON(r, &req); err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if strings.TrimSpace(req.Username) == "" {
		middleware.ErrorResponse(w, http.StatusBadRequest, "username is required")
		return
	}
	var perms []models.UserPermission
	if req.Permissions != nil {
		perms = *req.Permissions
		if perms == nil {
			perms = []models.UserPermission{}
		}
	}
	if err := h.auth.UpdateUser(id, strings.TrimSpace(req.Username), req.Password, req.Role, perms); err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, err.Error())
		return
	}
	if req.Access != nil {
		_ = h.db.SaveUserAccess(id, *req.Access)
		_ = h.db.MarkClientAuthHostsPending() // group membership may have changed
	}
	detail := fmt.Sprintf("Updated user: %s (role: %s)", req.Username, req.Role)
	if req.Password != "" {
		detail += "; password changed, signed out everywhere"
	}
	h.auditLog(r, "user_update", detail)
	middleware.JSONResponse(w, http.StatusOK, map[string]string{"status": "updated"})
}

func (h *Handler) handleDeleteUser(w http.ResponseWriter, r *http.Request) {
	id, err := h.parseID(r)
	if err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, "invalid id")
		return
	}
	name, err := h.auth.DeleteUser(id)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			middleware.ErrorResponse(w, http.StatusNotFound, "user not found")
			return
		}
		middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
		return
	}
	h.clientCertsChanged() // the user's certificates were revoked
	h.auditLog(r, "user_delete", fmt.Sprintf("Deleted user %s (ID %d) and signed them out", name, id))
	middleware.JSONResponse(w, http.StatusOK, map[string]string{"status": "deleted"})
}

func (h *Handler) handleListSecurityTags(w http.ResponseWriter, r *http.Request) {
	set := map[string]bool{}
	for _, host := range h.visibleHosts(r) {
		for _, t := range models.SplitTags(host.SecurityTag) {
			set[t] = true
		}
	}
	tags := make([]string, 0, len(set))
	for t := range set {
		tags = append(tags, t)
	}
	sort.Strings(tags)
	middleware.JSONResponse(w, http.StatusOK, tags)
}

func (h *Handler) handleToolchain(w http.ResponseWriter, r *http.Request) {
	middleware.JSONResponse(w, http.StatusOK, h.plugins.ResolveToolchain())
}

// DefaultProxyHeaders is the header set new hosts and routes start with: every common
// forwarding header on, with Host passed through unchanged.
func DefaultProxyHeaders() models.ProxyHeaders {
	return models.ProxyHeaders{
		Host: true, HostValue: "{host}", XRealIP: true, XForwardedFor: true, XForwardedProto: true,
		XForwardedHost: true, XForwardedPort: true, XForwardedPref: true, Forwarded: true,
	}
}
