package handlers

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Cerothen/CMDdy/internal/caddy"
	"github.com/Cerothen/CMDdy/internal/caddyfile"
	"github.com/Cerothen/CMDdy/internal/hoststats"
	"github.com/Cerothen/CMDdy/internal/middleware"
	"github.com/Cerothen/CMDdy/internal/models"
	"github.com/Cerothen/CMDdy/internal/notify"
	"github.com/Cerothen/CMDdy/internal/tunnel"
)

// setupTunnel creates the SSH reverse tunnel manager (started by StartThreatEngine).
func (h *Handler) setupTunnel() {
	m := tunnel.New(h.dataDir)
	tunnel.MainPorts = h.generator.MainPorts
	m.Settings = func() models.TunnelSettings { return h.db.GetTunnelSettings().Normalized() }
	m.SaveHostKey = func(fp string) {
		s := h.db.GetTunnelSettings()
		if s.HostKey == "" {
			s.HostKey = fp
			_ = h.db.SaveTunnelSettingsQuiet(s)
			_ = h.audit.LogSystem("tunnel_hostkey", "Remembered the SSH tunnel server's host key "+fp)
		}
	}
	m.Audit = func(action, details string) { _ = h.audit.LogSystem(action, details) }
	m.Notify = func(key, title, msg string) {
		if key == "refused" || key == "slow" || key == "slow:ok" {
			_ = h.audit.LogSystem("tunnel", title+": "+msg) // connects and outages are audited by the manager
		}
		if h.notifier == nil {
			return
		}
		// A recovery lets the next outage notify at once, and the other way round.
		if base, ok := strings.CutSuffix(key, ":ok"); ok {
			h.notifier.Forget("tunnel:" + base)
		} else {
			h.notifier.Forget("tunnel:" + key + ":ok")
		}
		h.notifier.Notify(notify.Event{Kind: models.NotifyTunnel, Key: "tunnel:" + key, Title: title, Message: msg})
	}
	m.SetLogFormat(h.db.GetTunnelSettings().LogFormat)
	m.AdminPort = adminPortOf(h.supervisor.AdminAPI())
	// Ports the running Caddy accepts the PROXY header on: read from the applied
	// Caddyfile, re-read when it changes.
	var ppMu sync.Mutex
	var ppVer uint64
	ppLoaded := false
	pp := map[int]bool{}
	m.ProxyPorts = func() map[int]bool {
		ppMu.Lock()
		defer ppMu.Unlock()
		if v := h.appliedVersion(); !ppLoaded || v != ppVer {
			b, ok := h.appliedText()
			if !ok {
				return map[int]bool{}
			}
			pp = caddyfile.TunnelProxyPorts(b)
			ppVer, ppLoaded = v, true
		}
		out := make(map[int]bool, len(pp))
		for k, v := range pp {
			out[k] = v
		}
		return out
	}
	m.Ready = func(s models.TunnelSettings) error {
		if !h.supervisor.Status().Running {
			return fmt.Errorf("Caddy is not running")
		}
		var missing []string
		for _, f := range s.Forwards {
			if !f.Loopback() {
				continue // UDP and other machines: nothing to wait for
			}
			c, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(f.LocalPort)), time.Second)
			if err != nil {
				missing = append(missing, strconv.Itoa(f.LocalPort))
				continue
			}
			_ = c.Close()
		}
		if len(missing) > 0 {
			return fmt.Errorf("Caddy is not listening on local port %s yet (apply the configuration, or add a host that uses it)", strings.Join(missing, ", "))
		}
		return nil
	}
	m.Sink = h.history
	h.setupPortTunnel(m)
	h.tunnel = m
}

// tunnelBucket is one period of the tunnel's history.
type tunnelBucket struct {
	T        time.Time `json:"t"`
	Conns    int64     `json:"conns"`
	BytesIn  int64     `json:"bytes_in"`
	BytesOut int64     `json:"bytes_out"`
	ChecksOK int64     `json:"checks_ok"`
	Failed   int64     `json:"checks_failed"`
	RttAvgMs float64   `json:"rtt_avg_ms"`
	RttMaxMs float64   `json:"rtt_max_ms"`
	UpSec    int64     `json:"up_sec"`
	DownSec  int64     `json:"down_sec"`
	Uptime   *float64  `json:"uptime"` // percent of the time connected while on (nil = off all period)
}

func toTunnelBucket(b hoststats.Bucket) tunnelBucket {
	tb := tunnelBucket{T: b.T, Conns: b.Requests, BytesIn: b.BytesIn, BytesOut: b.BytesOut, ChecksOK: b.HcOK, Failed: b.HcFail,
		RttAvgMs: b.HcAvgMs, RttMaxMs: b.MaxMs, UpSec: b.S2xx, DownSec: b.S5xx}
	if n := b.S2xx + b.S5xx; n > 0 {
		u := float64(b.S2xx) * 100 / float64(n)
		tb.Uptime = &u
	}
	return tb
}

// handleTunnelLogs returns the last lines of the tunnel's log file (?last=N, at most
// 5000), or only those after ?since=<RFC3339 time>.
func (h *Handler) handleTunnelLogs(w http.ResponseWriter, r *http.Request) {
	n := 1000
	if v, err := strconv.Atoi(r.URL.Query().Get("last")); err == nil && v > 0 {
		n = min(v, 5000)
	}
	lines := h.tunnel.ReadLog(n)
	if v := r.URL.Query().Get("since"); v != "" {
		since, err := time.Parse(time.RFC3339Nano, v)
		if err != nil {
			middleware.ErrorResponse(w, http.StatusBadRequest, "invalid since")
			return
		}
		i := 0
		for i < len(lines) && !lines[i].Time.After(since) {
			i++
		}
		lines = lines[i:]
	}
	if lines == nil {
		lines = []tunnel.LogLine{}
	}
	middleware.JSONResponse(w, http.StatusOK, map[string]interface{}{"lines": lines})
}

// handleTunnelHistory returns the tunnel's long-term history: traffic, connections,
// round trips and connected time, for the whole tunnel or one forwarded port.
func (h *Handler) handleTunnelHistory(w http.ResponseWriter, r *http.Request) {
	rng := r.URL.Query().Get("range")
	if _, ok := hoststats.Ranges[rng]; !ok {
		rng = "day"
	}
	id := hoststats.TunnelID
	port := 0
	if p := r.URL.Query().Get("port"); p != "" && p != "all" {
		n, err := strconv.Atoi(p)
		if err != nil || n < 1 || n > 65535 {
			middleware.ErrorResponse(w, http.StatusBadRequest, "invalid port")
			return
		}
		id, port = hoststats.TunnelPortID(n), n
	}
	buckets, total, err := h.history.History(id, rng)
	if err != nil {
		middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
		return
	}
	out := make([]tunnelBucket, 0, len(buckets))
	for _, b := range buckets {
		out = append(out, toTunnelBucket(b))
	}
	middleware.JSONResponse(w, http.StatusOK, map[string]interface{}{
		"range":   rng,
		"res":     hoststats.Ranges[rng].Res,
		"port":    port,
		"buckets": out,
		"total":   toTunnelBucket(total),
	})
}

// SetTunnelBinaries sets the ssh / plink paths from config.yaml.
func (h *Handler) SetTunnelBinaries(sshBin, plinkBin string) {
	h.tunnel.SSHPath = sshBin
	h.tunnel.PlinkPath = plinkBin
}

func adminPortOf(api string) int {
	if caddy.AdminSocket(api) != "" {
		return 0 // a Unix socket has no port to keep out of the tunnel
	}
	u, err := url.Parse(api)
	if err != nil {
		return 2019
	}
	if p, err := strconv.Atoi(u.Port()); err == nil {
		return p
	}
	return 2019
}

func maskTunnel(s models.TunnelSettings) models.TunnelSettings {
	if s.Password != "" {
		s.Password = secretMask
	}
	return s
}

type tunnelResponse struct {
	Settings   models.TunnelSettings `json:"settings"`
	Status     tunnel.Status         `json:"status"`
	KeyDir     string                `json:"key_dir"`
	AdminPort  int                   `json:"admin_port"`
	ClientHint string                `json:"client_hint"`
	// KnownHost is the server key OpenSSH remembered (in <data>/tunnel/known_hosts).
	KnownHost string `json:"known_host"`
	// Clients says which separate SSH programs (openssh, plink) were found.
	Clients map[string]bool `json:"clients"`
}

func (h *Handler) tunnelResponse() tunnelResponse {
	hint := "the system client is OpenSSH (ssh) from PATH, or ssh_bin in config.yaml"
	if runtime.GOOS == "windows" {
		hint = "the system client is plink.exe (PuTTY) in the data directory, plink_bin in config.yaml, or OpenSSH from PATH"
	}
	return tunnelResponse{Settings: maskTunnel(h.db.GetTunnelSettings().Normalized()), Status: h.tunnel.Status(),
		KeyDir: h.tunnel.Dir(), AdminPort: h.tunnel.AdminPort, ClientHint: hint, KnownHost: knownHostKey(h.tunnel.Dir()), Clients: h.tunnel.ClientsAvailable()}
}

func (h *Handler) handleGetTunnel(w http.ResponseWriter, r *http.Request) {
	middleware.JSONResponse(w, http.StatusOK, h.tunnelResponse())
}

func (h *Handler) handleTunnelStatus(w http.ResponseWriter, r *http.Request) {
	middleware.JSONResponse(w, http.StatusOK, h.tunnel.Status())
}

type tunnelInput struct {
	models.TunnelSettings
	// KeyText is a pasted private key; it is saved to <data>/tunnel/id_tunnel.
	KeyText string `json:"key_text"`
}

func validateTunnel(s models.TunnelSettings, adminPort int) error {
	if err := singleToken("Remote host", s.Host); err != nil {
		return err
	}
	if strings.HasPrefix(strings.TrimSpace(s.Host), "-") || strings.HasPrefix(strings.TrimSpace(s.User), "-") {
		return fmt.Errorf("the host and user name may not start with '-'")
	}
	if err := singleToken("User name", s.User); err != nil {
		return err
	}
	if strings.ContainsAny(s.User, "@:") {
		return fmt.Errorf("enter the user name without @ or :")
	}
	if err := singleLine("Key file", s.KeyFile); err != nil {
		return err
	}
	if err := singleLine("Password", s.Password); err != nil {
		return err
	}
	if err := singleToken("Host key", s.HostKey); err != nil {
		return err
	}
	if err := singleToken("Probe address", s.ProbeHost); err != nil {
		return err
	}
	if s.Enabled {
		if s.Client != models.TunnelWGAgent {
			if strings.TrimSpace(s.Host) == "" || strings.TrimSpace(s.User) == "" {
				return fmt.Errorf("enter the remote host and user name")
			}
			if s.Auth == "password" && s.Password == "" {
				return fmt.Errorf("enter the password, or use a key")
			}
			if s.Auth == "key" && strings.TrimSpace(s.KeyFile) == "" {
				return fmt.Errorf("choose a private key file, or paste a key")
			}
		}
		if len(s.Forwards) == 0 {
			return fmt.Errorf("add at least one port to forward")
		}
	}
	seen := map[string]bool{}
	for i, f := range s.Forwards {
		n := fmt.Sprintf("Forward %d", i+1)
		if f.RemotePort < 1 || f.RemotePort > 65535 || f.LocalPort < 1 || f.LocalPort > 65535 {
			return fmt.Errorf("%s: ports must be 1-65535", n)
		}
		if f.Loopback() && f.LocalPort == adminPort {
			return fmt.Errorf("%s: port %d is Caddy's admin API, which is never forwarded", n, adminPort)
		}
		b := strings.TrimSpace(f.RemoteBind)
		if b != "" && b != "*" && b != "localhost" && net.ParseIP(strings.Trim(b, "[]")) == nil {
			return fmt.Errorf("%s: the remote bind address must be an IP address (0.0.0.0 for every interface)", n)
		}
		if err := singleLine(n+" note", f.Note); err != nil {
			return err
		}
		if d := strings.Trim(strings.TrimSpace(f.DestHost), "[]"); d != "" && d != "localhost" && net.ParseIP(d) == nil {
			return fmt.Errorf("%s: the local destination must be an IP address", n)
		}
		if f.Protocol != "tcp" && f.Protocol != "udp" {
			return fmt.Errorf("%s: the protocol must be TCP or UDP", n)
		}
		k := f.Protocol + "/" + b + ":" + strconv.Itoa(f.RemotePort)
		if seen[k] {
			return fmt.Errorf("%s: remote port %d is listed twice", n, f.RemotePort)
		}
		seen[k] = true
		if s.CheckPort != 0 && f.RemotePort == s.CheckPort {
			return fmt.Errorf("%s: remote port %d is the tunnel check port; pick a different check port", n, f.RemotePort)
		}
	}
	if s.CheckPort < 0 || s.CheckPort > 65535 {
		return fmt.Errorf("the tunnel check port must be 1-65535")
	}
	return nil
}

func (h *Handler) handleSaveTunnel(w http.ResponseWriter, r *http.Request) {
	var in tunnelInput
	r.Body = http.MaxBytesReader(w, r.Body, 256<<10)
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	s := in.TunnelSettings
	s.Host = strings.TrimSpace(s.Host)
	s.User = strings.TrimSpace(s.User)
	s.KeyFile = strings.TrimSpace(s.KeyFile)
	for i := range s.Forwards {
		s.Forwards[i].RemoteBind = strings.TrimSpace(s.Forwards[i].RemoteBind)
		if s.Forwards[i].RemoteBind == "*" {
			s.Forwards[i].RemoteBind = "0.0.0.0"
		}
	}
	old := h.db.GetTunnelSettings()
	if s.Password == secretMask {
		s.Password = old.Password
	}
	if s.Auth != "password" {
		s.Password = ""
	}
	// A different server forgets the remembered host key.
	if !strings.EqualFold(s.Host, old.Host) || s.Port != old.Port {
		if s.HostKey == old.HostKey {
			s.HostKey = ""
		}
		_ = os.Remove(filepath.Join(h.tunnel.Dir(), "known_hosts"))
	}
	if key := strings.TrimSpace(in.KeyText); key != "" {
		if !strings.Contains(key, "PRIVATE KEY") && !strings.HasPrefix(key, "PuTTY-User-Key-File") {
			middleware.ErrorResponse(w, http.StatusBadRequest, "the pasted text is not a private key (OpenSSH or PuTTY .ppk)")
			return
		}
		if err := os.MkdirAll(h.tunnel.Dir(), 0o700); err != nil {
			middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
			return
		}
		name := "id_tunnel"
		if strings.HasPrefix(key, "PuTTY-User-Key-File") {
			name = "id_tunnel.ppk"
		}
		p := filepath.Join(h.tunnel.Dir(), name)
		if err := os.WriteFile(p, []byte(strings.ReplaceAll(key, "\r\n", "\n")+"\n"), 0o600); err != nil {
			middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
			return
		}
		_ = os.Chmod(p, 0o600)
		s.KeyFile = p
	}
	s = s.Normalized()
	if err := validateTunnel(s, h.tunnel.AdminPort); err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, err.Error())
		return
	}
	if s.Enabled && (s.Client == models.TunnelOpenSSH || s.Client == models.TunnelPlink) && !h.tunnel.ClientsAvailable()[s.Client] {
		middleware.ErrorResponse(w, http.StatusBadRequest, "the "+s.Client+" program was not found; install it or choose another tunnel type")
		return
	}
	if s.Auth == "key" && s.KeyFile != "" {
		b, err := os.ReadFile(s.KeyFile)
		if err != nil {
			middleware.ErrorResponse(w, http.StatusBadRequest, "key file "+s.KeyFile+" can't be read: "+err.Error())
			return
		}
		if s.Client == "builtin" && strings.HasPrefix(strings.TrimSpace(string(b)), "PuTTY-User-Key-File") {
			middleware.ErrorResponse(w, http.StatusBadRequest, "the built-in client needs an OpenSSH key, not a PuTTY .ppk key (PuTTYgen: Conversions > Export OpenSSH key), or choose the system SSH client")
			return
		}
	}
	if err := h.db.SaveTunnelSettings(s); err != nil {
		middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
		return
	}
	state := "off"
	if s.Enabled {
		state = "on"
	}
	h.auditLog(r, "tunnel_settings", fmt.Sprintf("SSH tunnel settings saved (%s, %s@%s:%d, %d forwards, log file %s)", state, s.User, s.Host, s.Port, len(s.Forwards), s.LogFormat))
	h.tunnel.SetLogFormat(s.LogFormat)
	// Changing the log file's format alone doesn't need a reconnect.
	same := old.Normalized()
	same.LogFormat = s.LogFormat
	if !reflect.DeepEqual(same, s) {
		h.tunnel.Restart()
	}
	middleware.JSONResponse(w, http.StatusOK, h.tunnelResponse())
}

func (h *Handler) handleRestartTunnel(w http.ResponseWriter, r *http.Request) {
	h.tunnel.Restart()
	h.auditLog(r, "tunnel_restart", "SSH tunnel restart requested")
	middleware.JSONResponse(w, http.StatusOK, map[string]string{"status": "restarting"})
}

func (h *Handler) handleForgetTunnelHostKey(w http.ResponseWriter, r *http.Request) {
	s := h.db.GetTunnelSettings()
	s.HostKey = ""
	if err := h.db.SaveTunnelSettingsQuiet(s); err != nil {
		middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
		return
	}
	_ = os.Remove(filepath.Join(h.tunnel.Dir(), "known_hosts"))
	h.auditLog(r, "tunnel_hostkey", "SSH tunnel host key forgotten (the next connection trusts the server's key)")
	h.tunnel.Restart()
	middleware.JSONResponse(w, http.StatusOK, h.tunnelResponse())
}

// handleTunnelSetupKey switches a tunnel connected with a password to key login: CMDdy
// creates a key, adds it to the login's authorized_keys on the server, checks it works,
// then saves key login and forgets the stored password
// (POST /api/settings/tunnel/setup-key).
func (h *Handler) handleTunnelSetupKey(w http.ResponseWriter, r *http.Request) {
	s := h.db.GetTunnelSettings().Normalized()
	ctx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
	defer cancel()
	path, err := h.tunnel.SetUpKeyLogin(ctx, s)
	if err != nil {
		code := http.StatusBadGateway
		if errors.Is(err, tunnel.ErrNotPassword) || errors.Is(err, tunnel.ErrNotConnected) {
			code = http.StatusConflict
		}
		middleware.ErrorResponse(w, code, err.Error())
		return
	}
	s.Auth, s.KeyFile, s.Password = "key", path, ""
	if err := h.db.SaveTunnelSettings(s); err != nil {
		middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
		return
	}
	h.auditLog(r, "tunnel_settings", fmt.Sprintf("SSH tunnel switched to key login (%s@%s:%d); the stored password was removed", s.User, s.Host, s.Port))
	h.tunnel.Restart()
	middleware.JSONResponse(w, http.StatusOK, h.tunnelResponse())
}

// knownHostKey returns the key type and the start of the key OpenSSH stored for the server.
func knownHostKey(dir string) string {
	b, err := os.ReadFile(filepath.Join(dir, "known_hosts"))
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(b), "\n") {
		f := strings.Fields(line)
		if len(f) >= 3 && !strings.HasPrefix(f[0], "#") {
			k := f[2]
			if len(k) > 24 {
				k = k[:12] + "…" + k[len(k)-12:]
			}
			return f[1] + " " + k
		}
	}
	return ""
}

// handleTunnelEnabled turns the tunnel on or off without touching its other settings
// (POST /api/settings/tunnel/enabled {"enabled": true}).
func (h *Handler) handleTunnelEnabled(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Enabled bool `json:"enabled"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&in); err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	s := h.db.GetTunnelSettings()
	s.Enabled = in.Enabled
	s = s.Normalized()
	if in.Enabled {
		if strings.TrimSpace(s.Host) == "" || strings.TrimSpace(s.User) == "" || len(s.Forwards) == 0 {
			middleware.ErrorResponse(w, http.StatusBadRequest, "fill in the remote host, user name and at least one forwarded port, then save, before turning the tunnel on")
			return
		}
		if err := validateTunnel(s, h.tunnel.AdminPort); err != nil {
			middleware.ErrorResponse(w, http.StatusBadRequest, err.Error())
			return
		}
	}
	if err := h.db.SaveTunnelSettings(s); err != nil {
		middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
		return
	}
	state := "off"
	if s.Enabled {
		state = "on"
	}
	h.auditLog(r, "tunnel_settings", "SSH tunnel turned "+state)
	h.tunnel.Restart()
	middleware.JSONResponse(w, http.StatusOK, h.tunnelResponse())
}
