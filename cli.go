package main

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/Cerothen/CMDdy/internal/audit"
	"github.com/Cerothen/CMDdy/internal/auth"
	"github.com/Cerothen/CMDdy/internal/config"
	"github.com/Cerothen/CMDdy/internal/database"
	"github.com/Cerothen/CMDdy/internal/models"
	"github.com/Cerothen/CMDdy/internal/updater"
)

const cliUsage = `Commands:
  cmddy token create [--user NAME] [--name NAME] [--expires-days N]
      Create an API token (default: the config.yaml admin). Writes the database directly.
  cmddy status                     Show the running Caddy instance
  cmddy hosts                      List hosts with their enabled and health state
  cmddy caddy start|stop|reload    Start, stop or reload Caddy
  cmddy update [--prerelease]      Install the newest release (or pre-release)

Every command takes --config and --datadir. All but "token create" talk to the running
server: --url (or CMDDY_URL, default from config.yaml's listen_addr) and --token (or
CMDDY_TOKEN). Add --json for the server's raw answer.
`

// runSubcommand runs "cmddy <command> ..." and returns its exit code. ok is false when
// args don't start with a command, so main goes on with the classic flags.
func runSubcommand(args []string, stdout, stderr io.Writer) (code int, ok bool) {
	if len(args) == 0 {
		return 0, false
	}
	var err error
	switch args[0] {
	case "token":
		if len(args) < 2 || args[1] != "create" {
			err = errors.New(`usage: cmddy token create [--user NAME] [--name NAME] [--expires-days N]`)
			break
		}
		err = cliTokenCreate(args[2:], stdout, stderr)
	case "status", "hosts", "update":
		err = cliRemote(args[0], "", args[1:], stdout, stderr)
	case "caddy":
		if len(args) < 2 || (args[1] != "start" && args[1] != "stop" && args[1] != "reload") {
			err = errors.New("usage: cmddy caddy start|stop|reload")
			break
		}
		err = cliRemote("caddy", args[1], args[2:], stdout, stderr)
	case "opnsense-check": // run by the port switch on the CMDdy page in OPNsense
		err = cliOPNsenseCheck(args[1:], stdout, stderr)
	case "help":
		fmt.Fprint(stdout, cliUsage)
	default:
		return 0, false
	}
	if errors.Is(err, flag.ErrHelp) {
		return 0, true
	}
	if err != nil {
		fmt.Fprintln(stderr, "Error:", err)
		return 1, true
	}
	return 0, true
}

// cliFlags are the options every command shares.
type cliFlags struct {
	fs                *flag.FlagSet
	config, dataDir   *string
	url, token        *string
	jsonOut           *bool
	user, name        *string
	expires           *int
	prerelease, allow *bool
}

func newCLIFlags(name string, stderr io.Writer, remote bool) *cliFlags {
	fs := flag.NewFlagSet("cmddy "+name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	f := &cliFlags{fs: fs,
		config:  fs.String("config", "", "Path to config.yaml"),
		dataDir: fs.String("datadir", "", "Path to data directory (defaults to ./data next to executable)"),
	}
	if remote {
		f.url = fs.String("url", os.Getenv("CMDDY_URL"), "CMDdy web interface address (default from listen_addr; env CMDDY_URL)")
		f.token = fs.String("token", os.Getenv("CMDDY_TOKEN"), "API token (env CMDDY_TOKEN)")
		f.jsonOut = fs.Bool("json", false, "Print the server's JSON answer")
	}
	return f
}

// cliConfig loads config.yaml the way the server does.
func cliConfig(cfgPath, dataDir string) (*config.Config, string, error) {
	if dataDir == "" {
		dataDir = config.DefaultDataDir()
	}
	if abs, err := filepath.Abs(dataDir); err == nil {
		dataDir = abs
	}
	cfg, err := config.Load(cfgPath, dataDir)
	if err != nil {
		return nil, dataDir, err
	}
	return cfg, dataDir, nil
}

// cliTokenCreate makes an API token straight in the database, so it works with no token
// yet and while the server runs (tokens are looked up per request, never cached).
func cliTokenCreate(args []string, stdout, stderr io.Writer) error {
	f := newCLIFlags("token create", stderr, false)
	f.user = f.fs.String("user", "", "Owner of the token (default: the config.yaml admin)")
	f.name = f.fs.String("name", "CLI", "Token name")
	f.expires = f.fs.Int("expires-days", 0, "Days until the token expires (0 = never)")
	if err := f.fs.Parse(args); err != nil {
		return err
	}
	name := strings.TrimSpace(*f.name)
	if name == "" || len(name) > 80 || strings.ContainsAny(name, "\r\n") {
		return errors.New("give the token a name (up to 80 characters)")
	}
	if *f.expires < 0 || *f.expires > 3650 {
		return errors.New("--expires-days must be between 0 (never) and 3650")
	}
	cfg, _, err := cliConfig(*f.config, *f.dataDir)
	if err != nil {
		return err
	}
	if *f.config == "" && cfg.LoadedFrom == "" {
		return errors.New("no config.yaml found: pass --config or --datadir")
	}
	if _, err := os.Stat(cfg.DBPath); err != nil {
		return fmt.Errorf("database %s: %v (pass --datadir, and run as the account CMDdy runs as)", cfg.DBPath, err)
	}
	db, err := database.New(cfg.DBPath)
	if err != nil {
		return err
	}
	defer db.Close()

	user := strings.TrimSpace(*f.user)
	if user == "" {
		if user = cfg.Username; user == "" {
			return errors.New("config.yaml has no admin username: pass --user")
		}
	}
	sess := &models.Session{Username: user}
	if cfg.Username != "" && user == cfg.Username {
		sess.Role = "admin"
	} else {
		u, err := db.GetUserByUsername(user)
		if err != nil {
			return fmt.Errorf("no user %q", user)
		}
		sess.UserID, sess.Role = u.ID, u.Role
	}
	a := auth.New(db, cfg.Username, cfg.PasswordHash)
	// The token gets everything its owner has.
	scopes := map[string]string{}
	var parts []string
	eff := a.Effective(sess).Features
	for _, ft := range models.Features {
		if lv := eff[ft]; lv == "view" || lv == "edit" {
			scopes[ft] = lv
			parts = append(parts, ft+":"+lv)
		}
	}
	isAdmin := sess.Role == "admin"
	if len(scopes) == 0 && !isAdmin {
		return fmt.Errorf("user %q has no access to give a token", user)
	}
	var exp *time.Time
	if *f.expires > 0 {
		t := time.Now().Add(time.Duration(*f.expires) * 24 * time.Hour)
		exp = &t
	}
	secret, t, err := a.NewAPIToken(user, name, scopes, isAdmin, exp)
	if err != nil {
		return err
	}
	if isAdmin {
		parts = append(parts, "admin")
	}
	var uid *int64
	if sess.UserID != 0 {
		uid = &sess.UserID
	}
	_ = audit.New(db).Log(uid, user, "api_token_created",
		fmt.Sprintf("API token %q (%s) created from the command line, scopes %s", t.Name, t.Prefix, strings.Join(parts, ", ")))
	fmt.Fprintln(stdout, secret)
	fmt.Fprintf(stderr, "Token %q for %s (%s). Shown only now; only its hash is saved.\n", t.Name, user, strings.Join(parts, ", "))
	return nil
}

// cliDefaultURL works out the web interface address from config.yaml. Loopback (and
// unspecified) addresses use plain HTTP, which CMDdy answers from the machine itself;
// other addresses use HTTPS and trust CMDdy's local CA.
func cliDefaultURL(cfg *config.Config, dataDir string) (string, *x509.CertPool) {
	host, port, err := net.SplitHostPort(cfg.ListenAddr)
	if err != nil {
		host, port = "", "8443"
	}
	plain := false
	switch strings.ToLower(strings.TrimSpace(cfg.UITLS)) {
	case "off", "false", "no", "http":
		plain = cfg.TLSCertFile == "" && cfg.TLSKeyFile == ""
	}
	ip := net.ParseIP(host)
	if host == "" || (ip != nil && ip.IsUnspecified()) {
		host = "127.0.0.1"
		ip = net.ParseIP(host)
	}
	if plain || host == "localhost" || (ip != nil && ip.IsLoopback()) {
		return "http://" + net.JoinHostPort(host, port), nil
	}
	var pool *x509.CertPool
	if cfg.TLSCertFile == "" {
		if pem, err := os.ReadFile(filepath.Join(dataDir, "ui-tls", "ca.crt")); err == nil {
			if pool, _ = x509.SystemCertPool(); pool == nil {
				pool = x509.NewCertPool()
			}
			pool.AppendCertsFromPEM(pem)
		}
	}
	return "https://" + net.JoinHostPort(host, port), pool
}

// apiClient calls the running server's API with an API token.
type apiClient struct {
	base, token string
	hc          *http.Client
}

func (c *apiClient) call(method, path string, body, out any) ([]byte, error) {
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, c.base+path, rd)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode >= 300 {
		var e struct {
			Error string `json:"error"`
		}
		if json.Unmarshal(data, &e) == nil && e.Error != "" {
			return data, fmt.Errorf("%s (HTTP %d)", e.Error, resp.StatusCode)
		}
		return data, fmt.Errorf("HTTP %d from %s %s", resp.StatusCode, method, path)
	}
	if out != nil {
		if err := json.Unmarshal(data, out); err != nil {
			return data, fmt.Errorf("unexpected answer from %s: %v", path, err)
		}
	}
	return data, nil
}

// cliRemote runs a command that is a thin wrapper over the server's API.
func cliRemote(cmd, sub string, args []string, stdout, stderr io.Writer) error {
	name := strings.TrimSpace(cmd + " " + sub)
	f := newCLIFlags(name, stderr, true)
	switch {
	case cmd == "update":
		f.prerelease = f.fs.Bool("prerelease", false, "Install the newest pre-release if it is newer than the newest release")
	case name == "caddy reload":
		f.allow = f.fs.Bool("allow-missing", false, "Reload even if some features need plugins this Caddy build lacks (they are left out)")
	}
	if err := f.fs.Parse(args); err != nil {
		return err
	}
	if *f.token == "" {
		return errors.New("no API token: pass --token or set CMDDY_TOKEN (make one with: cmddy token create)")
	}
	base := strings.TrimRight(*f.url, "/")
	var pool *x509.CertPool
	if base == "" {
		cfg, dataDir, err := cliConfig(*f.config, *f.dataDir)
		if err != nil {
			return err
		}
		base, pool = cliDefaultURL(cfg, dataDir)
	}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: pool}
	c := &apiClient{base: base, token: *f.token, hc: &http.Client{Timeout: 2 * time.Minute, Transport: tr}}

	raw := func(data []byte, err error) error {
		if err != nil {
			return err
		}
		_, err = stdout.Write(append(bytes.TrimSpace(data), '\n'))
		return err
	}
	switch name {
	case "status":
		if *f.jsonOut {
			return raw(c.call("GET", "/api/status", nil, nil))
		}
		var st struct {
			Running        bool   `json:"running"`
			PID            int    `json:"pid"`
			Uptime         string `json:"uptime"`
			Pending        bool   `json:"pending_reload"`
			PendingHosts   int    `json:"pending_hosts"`
			HTTPPort       int    `json:"http_port"`
			HTTPSPort      int    `json:"https_port"`
			CaddyBin       string `json:"caddy_bin"`
			CaddyAvailable bool   `json:"caddy_available"`
		}
		if _, err := c.call("GET", "/api/status", nil, &st); err != nil {
			return err
		}
		state := "stopped"
		if st.Running {
			state = fmt.Sprintf("running (pid %d", st.PID)
			if st.Uptime != "" {
				state += ", up " + st.Uptime
			}
			state += ")"
		}
		pending := "no"
		if st.Pending {
			pending = fmt.Sprintf("yes (%d host(s) changed)", st.PendingHosts)
		}
		bin := st.CaddyBin
		if !st.CaddyAvailable {
			bin += " (not found)"
		}
		tw := tabwriter.NewWriter(stdout, 0, 0, 2, ' ', 0)
		fmt.Fprintf(tw, "Caddy:\t%s\nPending reload:\t%s\nPorts:\t%d (HTTP), %d (HTTPS)\nBinary:\t%s\n", state, pending, st.HTTPPort, st.HTTPSPort, bin)
		return tw.Flush()

	case "hosts":
		var hosts []struct {
			ID        int64  `json:"id"`
			Name      string `json:"name"`
			Hostnames string `json:"hostnames"`
			Enabled   bool   `json:"enabled"`
			Pending   bool   `json:"pending"`
		}
		data, err := c.call("GET", "/api/hosts", nil, &hosts)
		if err != nil {
			return err
		}
		var health map[int64]models.HealthStatus
		hdata, err := c.call("GET", "/api/health", nil, &health)
		if err != nil {
			return err
		}
		if *f.jsonOut {
			_, err := fmt.Fprintf(stdout, "{\"hosts\":%s,\"health\":%s}\n", bytes.TrimSpace(data), bytes.TrimSpace(hdata))
			return err
		}
		sort.SliceStable(hosts, func(i, j int) bool { return hosts[i].ID < hosts[j].ID })
		tw := tabwriter.NewWriter(stdout, 0, 0, 2, ' ', 0)
		fmt.Fprintln(tw, "ID\tNAME\tHOSTNAMES\tENABLED\tHEALTH\tPENDING")
		for _, h := range hosts {
			hs := "-"
			if st, ok := health[h.ID]; ok {
				if hs = st.Overall; hs == "" {
					hs = st.State
				}
			}
			names := strings.Join(models.SplitList(h.Hostnames), ",")
			fmt.Fprintf(tw, "%d\t%s\t%s\t%s\t%s\t%s\n", h.ID, h.Name, names, yesNo(h.Enabled), hs, yesNo(h.Pending))
		}
		return tw.Flush()

	case "caddy start", "caddy stop", "caddy reload":
		var body any
		if sub == "reload" {
			body = map[string]bool{"allow_missing": *f.allow}
		}
		data, err := c.call("POST", "/api/caddy/"+sub, body, nil)
		if *f.jsonOut && data != nil {
			if werr := raw(data, nil); err == nil {
				return werr
			}
		}
		if err != nil {
			return err
		}
		if !*f.jsonOut {
			fmt.Fprintf(stdout, "Caddy %s.\n", map[string]string{"start": "started", "stop": "stopped", "reload": "reloaded"}[sub])
		}
		return nil

	case "update":
		var rl struct {
			Current  string `json:"current"`
			Releases []struct {
				updater.Release
				Installed bool `json:"installed"`
				Older     bool `json:"older"`
			} `json:"releases"`
		}
		if _, err := c.call("GET", "/api/updates/releases", nil, &rl); err != nil {
			return err
		}
		rels := make([]updater.Release, len(rl.Releases))
		for i, r := range rl.Releases {
			rels[i] = r.Release
		}
		best := updater.Newest(rels, *f.prerelease)
		if best == nil {
			return errors.New("no release found")
		}
		if updater.Valid(rl.Current) && updater.Compare(best.Tag, rl.Current) <= 0 {
			fmt.Fprintf(stdout, "CMDdy %s is up to date (newest: %s).\n", rl.Current, best.Tag)
			return nil
		}
		data, err := c.call("POST", "/api/updates/install", map[string]string{"tag": best.Tag}, nil)
		if err != nil {
			return err
		}
		if *f.jsonOut {
			return raw(data, nil)
		}
		fmt.Fprintf(stdout, "Installing CMDdy %s (was %s). CMDdy restarts when it is done.\n", best.Tag, rl.Current)
		return nil
	}
	return fmt.Errorf("unknown command %q", name)
}

func yesNo(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}
