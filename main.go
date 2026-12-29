package main

import (
	"context"
	"embed"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"log"
	"mime"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/Cerothen/CMDdy/internal/audit"
	"github.com/Cerothen/CMDdy/internal/auth"
	"github.com/Cerothen/CMDdy/internal/caddy"
	"github.com/Cerothen/CMDdy/internal/caddyfile"
	"github.com/Cerothen/CMDdy/internal/config"
	"github.com/Cerothen/CMDdy/internal/database"
	"github.com/Cerothen/CMDdy/internal/handlers"
	"github.com/Cerothen/CMDdy/internal/logfile"
	"github.com/Cerothen/CMDdy/internal/ondemand"
	"github.com/Cerothen/CMDdy/internal/plugins"
	"github.com/Cerothen/CMDdy/internal/service"
	"github.com/Cerothen/CMDdy/internal/threat"
	"github.com/Cerothen/CMDdy/internal/tunnel"
	"github.com/Cerothen/CMDdy/internal/updater"
	"github.com/Cerothen/CMDdy/internal/webtls"
	"golang.org/x/crypto/bcrypt"
)

//go:embed frontend/templates frontend/static
var frontendFS embed.FS

// helpFS holds the help documents shown in the UI's Help page (and readable on GitHub).
//
//go:embed README.md README-linux.md CHANGELOG.md docs
var helpFS embed.FS

var version = "dev"

// apiBodyLimit is the largest request body an API path accepts.
func apiBodyLimit(path string) int64 {
	switch path {
	case "/api/login":
		return 64 << 10
	case "/api/caddy/binaries/upload":
		return plugins.MaxBinarySize + 1 // one more, so the handler can say that it is too large
	case "/api/backup/upload":
		return handlers.MaxBackupSize + 1
	}
	return 32 << 20
}

// uiCSP is the Content-Security-Policy of the web UI page.
const uiCSP = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; " +
	"img-src 'self' data: blob:; connect-src 'self'; font-src 'self'; object-src 'none'; " +
	"base-uri 'none'; frame-ancestors 'none'; form-action 'self'"

func main() {
	// The SSH tunnel runs this program as its password helper (SSH_ASKPASS).
	if tunnel.AskPass() {
		return
	}
	if code, ok := runSubcommand(os.Args[1:], os.Stdout, os.Stderr); ok {
		os.Exit(code)
	}
	configFlag := flag.String("config", "", "Path to config.yaml")
	dataDirFlag := flag.String("datadir", "", "Path to data directory (defaults to ./data next to executable)")
	listenFlag := flag.String("listen", "", "HTTP listen address override (e.g. :8443)")
	versionFlag := flag.Bool("version", false, "Print version and exit")
	hashPwFlag := flag.String("hash-password", "", "Generate a bcrypt password hash for config.yaml and exit")
	installFlag := flag.Bool("install-service", false, "Install and start CMDdy as a system service (Windows service, systemd, OpenRC, launchd or rc.d) using --datadir/--config/--listen, then exit")
	uninstallFlag := flag.Bool("uninstall-service", false, "Stop and remove the CMDdy system service (the data directory is kept), then exit")
	initConfigFlag := flag.String("init-config", "", "Create a new config.yaml at this path with a random admin password (printed once), then exit")
	httpPortFlag := flag.Int("http-port", 0, "With --init-config: the default HTTP port Caddy serves hosts on (default 80)")
	httpsPortFlag := flag.Int("https-port", 0, "With --init-config: the default HTTPS port Caddy serves hosts on (default 443)")
	serviceUserFlag := flag.String("service-user", "", "Account the service runs as on Linux and FreeBSD (default cmddy, created if missing)")
	updateFlag := flag.Bool("update", false, "Download the newest release, stop the CMDdy service, install it the way CMDdy was installed (package manager or executable), start the service again, then exit")
	updateToFlag := flag.String("update-to", "", "With --update: install this release tag instead of the newest")
	prereleaseFlag := flag.Bool("prerelease", false, "With --update: include pre-releases")
	applyRequestFlag := flag.Bool("apply-update-request", false, "Install the update the web UI requested through the update helper's spool folder, as root (run by the package's cmddy-update service or cron job), then exit")
	flag.Usage = func() {
		fmt.Fprintf(flag.CommandLine.Output(), "Usage of %s:\n", os.Args[0])
		flag.PrintDefaults()
		fmt.Fprint(flag.CommandLine.Output(), "\n"+cliUsage)
	}
	flag.Parse()

	if *versionFlag {
		fmt.Printf("cmddy %s\n", version)
		return
	}

	if *applyRequestFlag {
		if err := applyUpdateRequest(); err != nil {
			fmt.Fprintln(os.Stderr, "Error:", err)
			os.Exit(1)
		}
		return
	}

	if *updateFlag {
		if err := updateCommand(*updateToFlag, *prereleaseFlag); err != nil {
			fmt.Fprintln(os.Stderr, "Error:", err)
			os.Exit(1)
		}
		return
	}

	if *hashPwFlag != "" {
		hash, err := bcrypt.GenerateFromPassword([]byte(*hashPwFlag), 12)
		if err != nil {
			log.Fatalf("failed to hash password: %v", err)
		}
		fmt.Println(string(hash))
		return
	}

	if *initConfigFlag != "" {
		if *httpPortFlag < 0 || *httpPortFlag > 65535 || *httpsPortFlag < 0 || *httpsPortFlag > 65535 {
			fmt.Fprintln(os.Stderr, "Error: ports must be between 1 and 65535")
			os.Exit(1)
		}
		pw, err := config.CreateConfig(*initConfigFlag, *httpPortFlag, *httpsPortFlag, *listenFlag)
		if err != nil {
			fmt.Fprintln(os.Stderr, "Error:", err)
			os.Exit(1)
		}
		fmt.Printf("Created %s\nSign in with  user: admin   password: %s\n(shown only now; only its hash is saved)\n", *initConfigFlag, pw)
		return
	}

	opts := serveOptions{configPath: *configFlag, dataDir: *dataDirFlag, listen: *listenFlag}

	if *installFlag || *uninstallFlag {
		if err := serviceCommand(opts, *installFlag, *serviceUserFlag); err != nil {
			fmt.Fprintln(os.Stderr, "Error:", err)
			os.Exit(1)
		}
		return
	}

	if service.RunningAsService() {
		// Under the Windows service manager there is no console: the log goes to
		// <datadir>/logs/cmddy/cmddy.log. Stop when the service is stopped.
		opts.service = true
		// After an update serve returns by itself; the service then reports a failure and
		// the recovery actions start the new executable.
		if err := service.Run(func(stop <-chan struct{}) { serve(opts, stop) }); err != nil {
			log.Fatalf("service: %v", err)
		}
		return
	}
	if exe := serve(opts, nil); exe != "" {
		// An update was installed: start the new executable (on Unix in this process).
		if err := updater.Restart(exe); err != nil {
			log.Fatalf("restart after update: %v (start CMDdy again by hand)", err)
		}
	}
}

// serveOptions are the command-line settings that pick the data and config.
type serveOptions struct {
	configPath string
	dataDir    string
	listen     string
	service    bool // running under the Windows service manager (no console)
}

// resolveDataDir returns the absolute data directory (default ./data next to the program).
func resolveDataDir(d string) string {
	if d == "" {
		d = config.DefaultDataDir()
	}
	if abs, err := filepath.Abs(d); err == nil {
		d = abs
	}
	return d
}

// serviceCommand installs or removes the system service.
func serviceCommand(o serveOptions, install bool, user string) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	if real, err := filepath.EvalSymlinks(exe); err == nil {
		exe = real
	}
	dataDir := resolveDataDir(o.dataDir)
	so := service.Options{Exe: exe, DataDir: dataDir, Listen: o.listen, User: user}
	if !install {
		return service.Uninstall(so)
	}
	if err := service.CanInstall(); err != nil {
		return err
	}
	cfgPath := o.configPath
	if cfgPath != "" {
		if cfgPath, err = filepath.Abs(cfgPath); err != nil {
			return err
		}
		if _, err := os.Stat(cfgPath); err != nil {
			return fmt.Errorf("config %s: %v", cfgPath, err)
		}
	} else {
		if err := os.MkdirAll(dataDir, 0o700); err != nil {
			return err
		}
		cfg, err := config.Load("", dataDir)
		if err != nil {
			return err
		}
		cfgPath = cfg.LoadedFrom
		if cfgPath == "" {
			// A service has no console to show the first-start password, so make the
			// config now and show it here.
			path, pw, err := config.CreateFirstRun(dataDir)
			if err != nil {
				return err
			}
			fmt.Printf("\n================================================================\n"+
				" Created %s\n"+
				" Sign in with  user: admin   password: %s\n"+
				" This password is shown only now; only its hash is saved.\n"+
				"================================================================\n\n", path, pw)
			cfgPath = path
		}
		if abs, err := filepath.Abs(cfgPath); err == nil {
			cfgPath = abs
		}
	}
	so.Config = cfgPath
	return service.Install(so)
}

// serve runs CMDdy until it gets SIGINT/SIGTERM or stop is closed. After an installed
// update it shuts down the same way and returns the executable to start again.
func serve(o serveOptions, stop <-chan struct{}) (restartExe string) {
	configFlag, dataDirFlag, listenFlag := &o.configPath, &o.dataDir, &o.listen
	dataDir := *dataDirFlag
	if dataDir == "" {
		dataDir = config.DefaultDataDir()
	}
	absDataDir, err := filepath.Abs(dataDir)
	if err == nil {
		dataDir = absDataDir
	}

	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		log.Fatalf("failed to create data directory %s: %v", dataDir, err)
	}

	var console io.Writer = os.Stderr
	if o.service {
		console = nil
	}
	appLog := logfile.NewApp(dataDir, console)
	log.SetOutput(appLog)

	cfg, err := config.Load(*configFlag, dataDir)
	if err != nil {
		log.Fatalf("failed to load configuration: %v", err)
	}
	// First run: no --config and no config.yaml in any of the usual places. Make one in the
	// data directory with a random admin password, shown once here.
	if *configFlag == "" && cfg.LoadedFrom == "" {
		path, pw, err := config.CreateFirstRun(dataDir)
		if err != nil {
			log.Fatalf("no config.yaml was found and one could not be created: %v", err)
		}
		if o.service {
			// Nobody sees the console, and the log may be shared with other programs.
			if err := os.WriteFile(filepath.Join(dataDir, "first-start.txt"), []byte("Sign in with  user: admin   password: "+pw+"\r\n"), 0o600); err != nil {
				log.Printf("first-start.txt: %v", err)
			}
		}
		fmt.Printf("\n================================================================\n"+
			" First start: created %s\n"+
			" Sign in with  user: admin   password: %s\n"+
			" This password is shown only now; only its hash is saved.\n"+
			" Change it later with --hash-password and edit config.yaml.\n"+
			"================================================================\n\n", path, pw)
		if cfg, err = config.Load(path, dataDir); err != nil {
			log.Fatalf("failed to load configuration: %v", err)
		}
	}

	cfgDir := ""
	if cfg.LoadedFrom != "" {
		cfgDir = filepath.Dir(cfg.LoadedFrom)
	}
	config.ResolveBinaries(cfg, cfgDir, dataDir)
	for _, p := range []*string{&cfg.TLSCertFile, &cfg.TLSKeyFile} {
		if *p != "" && !filepath.IsAbs(*p) {
			base := cfgDir
			if base == "" {
				base = dataDir
			}
			*p = filepath.Join(base, *p)
		}
	}

	if *listenFlag != "" {
		cfg.ListenAddr = *listenFlag
	}
	cfg.CaddyAdminAPI = adminAPIFor(cfg.CaddyAdminAPI, dataDir)

	if cfg.Username == "" || cfg.PasswordHash == "" {
		log.Printf("WARNING: superuser username or password_hash not set in config.yaml; superuser login will be disabled until configured")
	}

	if dbDir := filepath.Dir(cfg.DBPath); dbDir != "" && dbDir != "." {
		if err := os.MkdirAll(dbDir, 0o755); err != nil {
			log.Fatalf("failed to create database directory %s: %v", dbDir, err)
		}
	}

	db, err := database.New(cfg.DBPath)
	if err != nil {
		log.Fatalf("failed to initialize database: %v", err)
	}
	defer db.Close()

	// Daily upkeep: expired sign-ins, audit entries older than a year and sent
	// notifications older than their retention.
	go func() {
		for {
			_ = db.CleanExpiredSessions()
			if n, err := db.PruneAuditLogs(time.Now().Add(-database.AuditRetention)); err == nil && n > 0 {
				log.Printf("pruned %d audit log entries older than %s", n, database.AuditRetention)
			}
			_, _ = db.PruneNotifyHistory(time.Now().AddDate(0, 0, -db.NotifyHistoryDays()))
			time.Sleep(24 * time.Hour)
		}
	}()
	config.HardenPermissions(dataDir, cfg.LoadedFrom, cfg.DBPath, cfg.RequestsDBPath)

	authSvc := auth.New(db, cfg.Username, cfg.PasswordHash)
	sup := caddy.NewSupervisor(cfg.CaddyBin, cfg.CaddyAdminAPI, dataDir, db)
	met := caddy.NewMetricsCollector(cfg.CaddyAdminAPI)
	gen := caddyfile.New(db, dataDir, cfg.CaddyAdminAPI)
	gen.SetDefaultPorts(cfg.HTTPPort, cfg.HTTPSPort)
	if err := applyOPNsense(cfg.LoadedFrom, gen, db); err != nil {
		log.Printf("web ports set in OPNsense: %v (not used)", err)
	}
	// Caddy's on-demand TLS asks this loopback endpoint before obtaining a certificate.
	if askURL, err := ondemand.New(db).Listen(); err != nil {
		log.Printf("on-demand TLS ask endpoint: %v (on-demand TLS stays off)", err)
	} else {
		gen.SetOnDemandAsk(askURL)
	}
	plug := plugins.New(db, cfg.GoBin, cfg.XcaddyBin, cfg.CaddyBin, dataDir)
	plug.SetAgentSource(agentSource)
	aud := audit.New(db)

	_ = aud.LogSystem("startup", fmt.Sprintf("cmddy %s started (datadir=%s, listen=%s)", version, dataDir, cfg.ListenAddr))

	uiTLS := uiTLSFor(cfg, dataDir)
	handlers.AppVersion = version
	threat.SetVersion(version)
	mux := http.NewServeMux()
	h := handlers.New(db, authSvc, sup, met, gen, plug, aud)
	h.SetUITLS(uiTLS)
	h.RegisterRoutes(mux)
	h.SetConfigFile(cfg.LoadedFrom)
	h.SetListenAddr(cfg.ListenAddr)
	if cfg.CentralLogs {
		// From here on: problems that stop CMDdy earlier still show in the service log.
		log.Printf("central_logs is on: the log continues in %s", appLog.File.Path)
		appLog.Centralize()
	}
	h.SetAppLog(appLog)
	installedState(cfg, db)
	if fi, err := os.Stat("/usr/local/opnsense"); err == nil && fi.IsDir() {
		if err := h.WriteOPNsenseStatsKey(filepath.Join(dataDir, handlers.OPNsenseStatsKeyFile)); err != nil {
			log.Printf("statistics for the OPNsense pages: %v (not shown there)", err)
		}
	}
	h.SetTunnelBinaries(cfg.SSHBin, cfg.PlinkBin)
	restartCh := make(chan struct{}, 1)
	h.SetRestart(func() {
		select {
		case restartCh <- struct{}{}:
		default:
		}
	})
	if p := strings.TrimSpace(cfg.StatsAPIPath); p != "" && p != handlers.StatsAPIPath {
		log.Printf("stats_api_path %q is no longer used: the statistics are part of the API at %s", p, handlers.StatsAPIPath)
	}
	if err := h.SetRequestsDB(cfg.RequestsDBPath); err != nil {
		log.Printf("request history database %s: %v (request history is off)", cfg.RequestsDBPath, err)
		_ = aud.LogSystem("requests_db_failed", err.Error())
	}
	sup.SetRestartPolicy(h.RestartPolicy)
	sup.SetMemLimit(h.CaddyMemLimit)
	sup.SetPreStart(h.EnsureCaddyfile)
	sup.SetConfigSource(h.AppliedConfig)
	h.ApplyBinarySelection()
	// Caddy now keeps its certificates inside the data directory; copy existing ones over once.
	if gs, err := db.GetGlobalSettings(); err == nil && strings.TrimSpace(gs.StorageDir) == "" {
		_ = caddy.EnsureHome(dataDir)
		if src, err := caddy.MigrateLegacyStorage(dataDir); err != nil {
			log.Printf("copying Caddy certificates from %s: %v", src, err)
			_ = aud.LogSystem("caddy_storage_migrate_failed", err.Error())
		} else if src != "" {
			log.Printf("copied Caddy certificates from %s into %s", src, caddy.StorageDir(dataDir))
			_ = aud.LogSystem("caddy_storage_migrated", "Copied certificates, local CA and ACME accounts from "+src+" into "+caddy.StorageDir(dataDir)+" (originals left in place)")
		}
	}
	h.StartThreatEngine()
	go h.AutoStart()

	staticFS, err := fs.Sub(frontendFS, "frontend/static")
	if err != nil {
		log.Fatalf("failed to load embedded static assets: %v", err)
	}
	indexHTML, err := frontendFS.ReadFile("frontend/templates/index.html")
	if err != nil {
		log.Fatalf("failed to load embedded index.html: %v", err)
	}

	staticHandler := http.StripPrefix("/static/", http.FileServer(http.FS(staticFS)))

	rootHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// The UI is never framed by other sites (clickjacking) and responses are not sniffed.
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "same-origin")
		if r.URL.Path == "/ui-ca.crt" && uiTLS != nil && uiTLS.Auto() {
			// The local CA that signs the web UI certificate, for adding to a trust store.
			w.Header().Set("Content-Type", "application/x-x509-ca-cert")
			w.Header().Set("Content-Disposition", `attachment; filename="cmddy-local-ca.crt"`)
			http.ServeFile(w, r, uiTLS.CAFile())
			return
		}
		if r.URL.Path == "/status" || r.URL.Path == "/status.json" {
			// Public status page (only when turned on in Global Settings > Status page).
			h.ServeStatusPage(w, r)
			return
		}
		if strings.HasPrefix(r.URL.Path, "/api/") {
			r.Body = http.MaxBytesReader(w, r.Body, apiBodyLimit(r.URL.Path))
			// API answers carry config and account data: never kept by a browser or proxy cache.
			w.Header().Set("Cache-Control", "no-store")
			mux.ServeHTTP(w, r)
			return
		}
		if strings.HasPrefix(r.URL.Path, "/static/") {
			staticHandler.ServeHTTP(w, r)
			return
		}
		if strings.HasPrefix(r.URL.Path, "/help-files/") {
			serveHelpFile(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		// The UI loads only its own script and styles, so injected markup can't run code
		// or send data elsewhere even if some text slipped past escaping.
		w.Header().Set("Content-Security-Policy", uiCSP)
		w.Header().Set("Cache-Control", "no-cache")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(indexHTML)
	})

	srv := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           rootHandler,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       5 * time.Minute, // a slow client can't hold a connection open forever
		IdleTimeout:       2 * time.Minute,
		MaxHeaderBytes:    64 << 10,
	}

	// Graceful shutdown
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)

	shutdownDone := make(chan struct{})
	go func() {
		defer close(shutdownDone)
		select {
		case sig := <-sigCh:
			log.Printf("received signal %v, shutting down...", sig)
		case <-stop:
			log.Printf("service stop requested, shutting down...")
		case <-restartCh:
			if h.ResetRequested() {
				log.Printf("reset to a fresh install requested, restarting...")
			} else {
				log.Printf("update installed, restarting...")
			}
			restartExe = h.Executable()
		}
		h.Shutdown()
		if sup.Status().Running {
			if err := sup.Stop(); err != nil {
				log.Printf("error stopping caddy: %v", err)
			}
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := srv.Shutdown(ctx); err != nil {
			log.Printf("HTTP server shutdown error: %v", err)
		}
		if h.ResetRequested() {
			// Everything is stopped: delete the data (config.yaml stays) so the restart
			// comes up as a new installation.
			keyPath := db.KeyPath()
			_ = db.Close()
			if err := wipeDataDir(dataDir, []string{cfg.LoadedFrom}, []string{cfg.DBPath, cfg.RequestsDBPath, keyPath}); err != nil {
				log.Printf("reset: some files could not be deleted: %v", err)
			} else {
				log.Printf("reset: data directory %s wiped", dataDir)
			}
		}
	}()

	if uiTLS != nil {
		ln, err := uiTLS.Listen(cfg.ListenAddr)
		if err != nil {
			log.Fatalf("server error: %v", err)
		}
		log.Printf("CMDdy %s listening on https://%s (data dir: %s)", version, cfg.ListenAddr, dataDir)
		if err := srv.Serve(ln); err != nil && err != http.ErrServerClosed {
			log.Fatalf("server error: %v", err)
		}
		<-shutdownDone
		return restartExe
	}
	log.Printf("CMDdy %s listening on http://%s (data dir: %s)", version, cfg.ListenAddr, dataDir)
	if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		log.Fatalf("server error: %v", err)
	}
	<-shutdownDone
	return restartExe
}

// uiTLSFor sets up HTTPS for the web UI: configured certificate files, else the
// local CA (unless ui_tls is "off"). nil means plain HTTP.
func uiTLSFor(cfg *config.Config, dataDir string) *webtls.Manager {
	if cfg.TLSCertFile != "" || cfg.TLSKeyFile != "" {
		m, err := webtls.NewFiles(cfg.TLSCertFile, cfg.TLSKeyFile)
		if err != nil {
			log.Fatalf("web UI certificate (tls_cert_file / tls_key_file): %v", err)
		}
		return m
	}
	switch strings.ToLower(strings.TrimSpace(cfg.UITLS)) {
	case "off", "false", "no", "http":
		return nil
	}
	m, err := webtls.NewAuto(dataDir)
	if err != nil {
		log.Printf("web UI: could not set up the local CA, serving plain HTTP: %v", err)
		return nil
	}
	return m
}

// adminAPIFor picks Caddy's admin API address. The default (an HTTP port on localhost
// that any local user or process could use to reconfigure Caddy) becomes a Unix socket
// inside the data directory that only CMDdy's account can open, on every system that has
// them (Linux, macOS, the BSDs, Windows 10 1803 and later). Any other value in
// config.yaml is kept as it is.
func adminAPIFor(configured, dataDir string) string {
	c := strings.TrimRight(strings.TrimSpace(configured), "/")
	if c != "" && c != "http://localhost:2019" {
		return configured
	}
	dir := filepath.Join(dataDir, "caddy")
	sock := filepath.Join(dir, "admin.sock")
	if len(sock) > 100 { // Unix socket paths are limited to about 108 bytes
		log.Printf("data directory path is too long for Caddy's admin socket; using http://localhost:2019")
		return "http://localhost:2019"
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "http://localhost:2019"
	}
	if !unixSocketsWork(dir) {
		log.Printf("this system can't use a Unix socket for Caddy's admin API; using http://localhost:2019")
		return "http://localhost:2019"
	}
	// Caddy's form: unix//path on Unix, unix/C:/path on Windows.
	return "unix/" + filepath.ToSlash(sock)
}

// unixSocketsWork reports whether a Unix socket can be opened in dir (older Windows
// versions have none).
func unixSocketsWork(dir string) bool {
	p := filepath.Join(dir, fmt.Sprintf(".probe-%d.sock", os.Getpid()))
	_ = os.Remove(p)
	l, err := net.Listen("unix", p)
	if err != nil {
		return false
	}
	_ = l.Close()
	_ = os.Remove(p)
	return true
}

// serveHelpFile serves the embedded help documents: the READMEs, CHANGELOG.md and docs/.
func serveHelpFile(w http.ResponseWriter, r *http.Request) {
	name := path.Clean(strings.TrimPrefix(r.URL.Path, "/help-files/"))
	allowed := name == "README.md" || name == "README-linux.md" || name == "CHANGELOG.md" || strings.HasPrefix(name, "docs/")
	if !allowed || strings.Contains(name, "..") {
		http.NotFound(w, r)
		return
	}
	b, err := helpFS.ReadFile(name)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	ct := mime.TypeByExtension(path.Ext(name))
	if strings.HasSuffix(name, ".md") {
		ct = "text/markdown; charset=utf-8"
	}
	if ct == "" {
		ct = "application/octet-stream"
	}
	w.Header().Set("Content-Type", ct)
	w.Header().Set("Cache-Control", "no-cache")
	_, _ = w.Write(b)
}

// installedState records in the database, once, whether first-run setup is complete
// and returns it. A database from before the flag counts as set up when config.yaml
// says "installed: true" (written by v2026.12.01.2306) or it already has users or
// hosts, so an upgrade isn't sent back through the setup wizard. A new database is not.
func installedState(cfg *config.Config, db *database.DB) bool {
	inst, set, err := db.Installed()
	if err != nil {
		log.Printf("could not read the setup state: %v", err)
		return true // never lock an existing install into the wizard on a read error
	}
	if set {
		return inst
	}
	inst, err = db.HasUsersOrHosts()
	if err != nil {
		log.Printf("could not check for an existing setup: %v", err)
	}
	if cfg.Installed != nil && *cfg.Installed {
		inst = true
	}
	if err := db.SetInstalled(inst); err != nil {
		log.Printf("could not save the setup state: %v", err)
	}
	return inst
}
