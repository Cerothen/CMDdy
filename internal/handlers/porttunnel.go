package handlers

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/idna"

	"github.com/Cerothen/CMDdy/internal/database"
	"github.com/Cerothen/CMDdy/internal/middleware"
	"github.com/Cerothen/CMDdy/internal/models"
	"github.com/Cerothen/CMDdy/internal/notify"
	"github.com/Cerothen/CMDdy/internal/plugins"
	"github.com/Cerothen/CMDdy/internal/portagent"
	"github.com/Cerothen/CMDdy/internal/tunnel"
)

// Port tunnel WireGuard: CMDdy's interface, the installed agents and their builds.
//
// Agent builds live in <data>/build/agents, which backups leave out:
//   - cache/<source>-<version>/cmddy-port-agent-<os>-<arch>: SSH-controlled agents, reused
//     on every connection until CMDdy or the agent source changes.
//   - agent-<id>/cmddy-port-agent[.exe]: an installed agent with its keys, interface and
//     default port compiled in; deleted with the agent and rebuilt from the agent popup.
//
// A shared agent (several CMDdy instances) is the cached build plus the tunnel.json CMDdy
// exports for it, so it has no build of its own.

// agentJob is a running or finished agent build shown in the build popup.
type agentJob struct {
	mu      sync.Mutex
	running bool
	log     strings.Builder
	err     string
	done    time.Time
}

func (j *agentJob) Write(p []byte) (int, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.log.Len() < 1<<20 {
		j.log.Write(p)
	}
	return len(p), nil
}

type agentBuilds struct {
	mu   sync.Mutex
	jobs map[string]*agentJob // by agentJobKey or "shared-<platform>"
	// cacheMu serializes SSH-controlled agent builds per platform.
	cacheMu sync.Mutex
}

func (h *Handler) agentDir() string { return h.plugins.AgentDir() }

func agentFileName(osArch string) string {
	if strings.HasPrefix(osArch, "windows-") {
		return "cmddy-port-agent.exe"
	}
	return "cmddy-port-agent"
}

// agentPath is the stored build of an installed agent.
func (h *Handler) agentPath(a models.WGAgent) string {
	return filepath.Join(h.agentDir(), "agent-"+strconv.FormatInt(a.ID, 10), agentFileName(a.OSArch))
}

// setupPortTunnel connects the tunnel manager's WireGuard modes and makes sure the
// WireGuard interface exists.
func (h *Handler) setupPortTunnel(m *tunnel.Manager) {
	if _, ok := h.db.GetWGInterface(); !ok {
		if err := h.createWGInterface(models.DefaultWGSubnet); err != nil {
			log.Printf("port tunnel: create the WireGuard interface: %v", err)
		}
	}
	m.WG = tunnel.WGHooks{
		Interface: h.db.GetWGInterface,
		Agents: func() []models.WGAgent {
			a, _ := h.db.ListWGAgents()
			return a
		},
		Sites:       h.tunnelSites,
		AgentBinary: h.cachedAgent,
	}
}

// tunnelSites is what shared agents route to this CMDdy: the hostnames of every enabled
// host, with international names in the form browsers send.
func (h *Handler) tunnelSites() tunnel.Sites {
	hp, sp := h.generator.MainPorts()
	hosts, err := h.db.ListHosts()
	if err != nil {
		log.Printf("port tunnel: list the hostnames: %v", err)
	}
	return tunnel.Sites{HTTPPort: hp, HTTPSPort: sp, Hosts: siteHostnames(hosts)}
}

func siteHostnames(hosts []models.Host) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, ho := range hosts {
		if !ho.Enabled {
			continue
		}
		for _, n := range splitHostnames(ho.Hostnames) {
			n = strings.ToLower(strings.TrimSpace(n))
			if i := strings.Index(n, "://"); i >= 0 {
				n = n[i+3:]
			}
			n, _, _ = strings.Cut(n, "/")
			if hn, _, err := net.SplitHostPort(n); err == nil {
				n = hn
			}
			if a, err := idna.Punycode.ToASCII(n); err == nil {
				n = a
			}
			// "*" alone (every hostname) is the agent's Receive Unmatched Traffic setting.
			if n == "" || n == "*" || strings.ContainsAny(n, "{}") || seen[n] {
				continue
			}
			seen[n] = true
			out = append(out, n)
		}
	}
	sort.Strings(out)
	return out
}

func (h *Handler) createWGInterface(subnet string) error {
	p, err := netip.ParsePrefix(subnet)
	if err != nil || !p.Addr().Is4() || p.Bits() > 29 || p.Bits() < 8 {
		return fmt.Errorf("the subnet must be an IPv4 range from /8 to /29, such as %s", models.DefaultWGSubnet)
	}
	priv, pub, err := portagent.GenerateWGKey()
	if err != nil {
		return err
	}
	return h.db.SaveWGInterface(models.WGInterface{PrivateKey: priv, PublicKey: pub, Subnet: p.Masked().String()})
}

// cachedAgentPath is where the generic agent (no keys inside) for a platform is kept.
func (h *Handler) cachedAgentPath(osArch string) string {
	return filepath.Join(h.agentDir(), "cache", h.plugins.AgentSourceHash()+"-"+safeName(AppVersion), "cmddy-port-agent-"+osArch)
}

// cachedAgent returns the generic agent for a platform, used by the SSH-controlled type and
// shared agents, building it once per CMDdy version and agent source.
func (h *Handler) cachedAgent(ctx context.Context, osArch string, logf func(string, ...any)) (string, error) {
	goos, goarch, ok := strings.Cut(osArch, "-")
	if !ok || !models.ValidWGAgentOSArch(osArch) {
		return "", fmt.Errorf("unknown platform %q", osArch)
	}
	h.builds.cacheMu.Lock()
	defer h.builds.cacheMu.Unlock()
	out := h.cachedAgentPath(osArch)
	dir := filepath.Dir(out)
	if _, err := os.Stat(out); err == nil {
		return out, nil
	}
	// Builds of other versions are no longer used.
	if old, _ := filepath.Glob(filepath.Join(h.agentDir(), "cache", "*")); len(old) > 0 {
		for _, o := range old {
			if o != dir {
				_ = os.RemoveAll(o)
			}
		}
	}
	logf("[tunnel] building the agent for %s (once; later connections reuse it)", osArch)
	lw := &lineLogger{logf: logf, prefix: "[build] "}
	err := h.plugins.BuildAgent(ctx, plugins.AgentBuild{GOOS: goos, GOARCH: goarch, Version: AppVersion, Output: out,
		UPX: h.db.GetTunnelSettings().AgentUPX}, lw)
	lw.flush()
	if err != nil {
		h.notifyAgentBuild("Tunnels: agent build failed", fmt.Sprintf("Building the agent for %s failed: %v", osArch, err))
		return "", err
	}
	return out, nil
}

func safeName(s string) string {
	return strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '.' || r == '-' {
			return r
		}
		return '_'
	}, s)
}

// lineLogger sends whole lines of build output to logf.
type lineLogger struct {
	logf   func(string, ...any)
	prefix string
	buf    []byte
}

func (l *lineLogger) Write(p []byte) (int, error) {
	l.buf = append(l.buf, p...)
	for {
		i := strings.IndexByte(string(l.buf), '\n')
		if i < 0 {
			break
		}
		if line := strings.TrimSpace(string(l.buf[:i])); line != "" {
			l.logf("%s%s", l.prefix, line)
		}
		l.buf = l.buf[i+1:]
	}
	return len(p), nil
}

func (l *lineLogger) flush() {
	if line := strings.TrimSpace(string(l.buf)); line != "" {
		l.logf("%s%s", l.prefix, line)
	}
	l.buf = nil
}

func (h *Handler) notifyAgentBuild(title, msg string) {
	_ = h.audit.LogSystem("tunnel_agent_build", title+": "+msg)
	if h.notifier != nil {
		h.notifier.Notify(notify.Event{Kind: models.NotifyTunnel, Key: "tunnel:agent-build:" + strconv.FormatInt(time.Now().UnixNano(), 10), Title: title, Message: msg})
	}
}

// ---------- API ----------

type wgAgentView struct {
	models.WGAgent
	OutOfSync bool                `json:"out_of_sync"`
	HasBuild  bool                `json:"has_build"`
	Building  bool                `json:"building"`
	BuildSize int64               `json:"build_size"`
	Status    *tunnel.AgentStatus `json:"status"`
}

type wgResponse struct {
	Interface models.WGInterface `json:"interface"`
	Agents    []wgAgentView      `json:"agents"`
	OSArch    []string           `json:"os_arch"`
	// DefaultUDPPort is offered for new agents: the port CMDdy's own UI listens on.
	DefaultUDPPort int    `json:"default_udp_port"`
	Version        string `json:"version"`
}

func (h *Handler) wgResponse() wgResponse {
	iface, _ := h.db.GetWGInterface()
	agents, _ := h.db.ListWGAgents()
	st := map[int64]tunnel.AgentStatus{}
	if s := h.tunnel.Status(); h.db.GetTunnelSettings().Client == models.TunnelWGAgent {
		for _, a := range s.Agents {
			st[a.ID] = a
		}
	}
	out := wgResponse{Interface: iface, Agents: []wgAgentView{}, OSArch: models.WGAgentOSArch, DefaultUDPPort: h.listenPort(), Version: AppVersion}
	for _, a := range agents {
		v := wgAgentView{WGAgent: a, OutOfSync: a.OutOfSync(iface.PublicKey)}
		if fi, err := os.Stat(h.agentPath(a)); err == nil {
			v.HasBuild, v.BuildSize = true, fi.Size()
		}
		if j := h.job(agentJobKey(a.ID), false); j != nil {
			j.mu.Lock()
			v.Building = j.running
			j.mu.Unlock()
		}
		if s, ok := st[a.ID]; ok {
			v.Status = &s
		}
		out.Agents = append(out.Agents, v)
	}
	return out
}

// listenPort is the TCP port of CMDdy's web UI, the default UDP port of new agents.
func (h *Handler) listenPort() int {
	if _, p, err := net.SplitHostPort(h.listenAddr); err == nil {
		if n, err := strconv.Atoi(p); err == nil && n > 0 {
			return n
		}
	}
	return models.DefaultWGPort
}

func (h *Handler) handleGetWG(w http.ResponseWriter, r *http.Request) {
	middleware.JSONResponse(w, http.StatusOK, h.wgResponse())
}

func (h *Handler) restartIfWG() {
	if h.db.GetTunnelSettings().WireGuard() {
		h.tunnel.Restart()
	}
}

func (h *Handler) handleRegenerateWG(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Confirm string `json:"confirm"`
		Subnet  string `json:"subnet"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&in); err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	if in.Confirm != "REGENERATE" {
		middleware.ErrorResponse(w, http.StatusBadRequest, "type REGENERATE to confirm")
		return
	}
	subnet := strings.TrimSpace(in.Subnet)
	if subnet == "" {
		if cur, ok := h.db.GetWGInterface(); ok {
			subnet = cur.Subnet
		} else {
			subnet = models.DefaultWGSubnet
		}
	}
	agents, _ := h.db.ListWGAgents()
	if err := h.createWGInterface(subnet); err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, err.Error())
		return
	}
	h.auditLog(r, "tunnel_wg_regenerate", fmt.Sprintf("WireGuard interface regenerated (subnet %s, %d agent(s) need a rebuild)", subnet, len(agents)))
	h.restartIfWG()
	middleware.JSONResponse(w, http.StatusOK, h.wgResponse())
}

type agentInput struct {
	Name    string `json:"name"`
	OSArch  string `json:"os_arch"`
	Host    string `json:"host"`
	UDPPort int    `json:"udp_port"`
	Enabled *bool  `json:"enabled"`
	// Kind is dedicated (default) or shared; it can't be changed later.
	Kind     string `json:"kind"`
	CatchAll *bool  `json:"catch_all"`
	// Transport is wireguard (default) or websocket; it can't be changed later.
	Transport string `json:"transport"`
	// WSPath is the URL path of a WebSocket, for a proxy in front of the agent.
	WSPath string `json:"ws_path"`
}

func (in *agentInput) validate(create bool) error {
	in.Name, in.Host, in.WSPath = strings.TrimSpace(in.Name), strings.TrimSpace(in.Host), strings.TrimSpace(in.WSPath)
	if err := singleLine("Name", in.Name); err != nil {
		return err
	}
	if err := singleToken("Hostname", in.Host); err != nil {
		return err
	}
	if in.Host == "" || strings.HasPrefix(in.Host, "-") {
		return errors.New("enter the agent's hostname or IP address")
	}
	if in.UDPPort < 1 || in.UDPPort > 65535 {
		return errors.New("the agent port must be 1-65535")
	}
	if in.Transport != models.AgentWebSocket {
		in.WSPath = ""
	}
	if in.WSPath != "" {
		if err := singleToken("URL Path", in.WSPath); err != nil {
			return err
		}
		if u, err := url.Parse(in.WSPath); err != nil || !strings.HasPrefix(in.WSPath, "/") || strings.HasPrefix(in.WSPath, "//") || u.Fragment != "" {
			return errors.New("the URL path must start with one / and have no #")
		}
	}
	if !create {
		return nil
	}
	switch in.Transport {
	case "":
		in.Transport = models.AgentWireGuard
	case models.AgentWireGuard, models.AgentWebSocket:
	default:
		return errors.New("the connection must be wireguard or websocket")
	}
	switch in.Kind {
	case models.AgentShared:
		in.OSArch = "" // the same config works on every platform
	case "", models.AgentDedicated:
		if !models.ValidWGAgentOSArch(in.OSArch) {
			return errors.New("choose the agent's OS and architecture")
		}
	default:
		return errors.New("the agent type must be dedicated or shared")
	}
	return nil
}

func (h *Handler) handleCreateWGAgent(w http.ResponseWriter, r *http.Request) {
	var in agentInput
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8<<10)).Decode(&in); err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	if err := in.validate(true); err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, err.Error())
		return
	}
	priv, pub, err1 := portagent.GenerateWGKey()
	hostKey, _, err2 := portagent.GenerateSSHKey("cmddy-port-agent")
	clientKey, _, err3 := portagent.GenerateSSHKey("cmddy")
	if err := errors.Join(err1, err2, err3); err != nil {
		middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
		return
	}
	inUse := h.db.SharedAgentInUse()
	a, err := h.db.CreateWGAgent(models.WGAgent{Name: in.Name, Kind: in.Kind, Transport: in.Transport, WSPath: in.WSPath, CatchAll: in.CatchAll != nil && *in.CatchAll, OSArch: in.OSArch, Host: in.Host, UDPPort: in.UDPPort, Enabled: in.Enabled == nil || *in.Enabled,
		PrivateKey: priv, PublicKey: pub, SSHHostKey: hostKey, SSHClientKey: clientKey})
	if err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, err.Error())
		return
	}
	h.auditLog(r, "tunnel_agent_create", fmt.Sprintf("Tunnel agent %d added (%s, %s, %s:%d)", a.ID, agentPlatform(a), a.Transport, a.Host, a.UDPPort))
	if !a.Shared() {
		h.startAgentBuild(a.ID)
	}
	h.sharedAgentChanged(inUse)
	h.restartIfWG()
	middleware.JSONResponse(w, http.StatusOK, h.wgResponse())
}

func agentPlatform(a models.WGAgent) string {
	if a.Shared() {
		return "shared"
	}
	return a.OSArch
}

// sharedAgentChanged marks the Caddy configuration as changed when the first shared agent
// is enabled or the last one goes: the Caddyfile has an option for them.
func (h *Handler) sharedAgentChanged(before bool) {
	if h.db.SharedAgentInUse() != before {
		_ = h.db.SetPendingReload(true)
	}
}

func agentID(r *http.Request) (int64, error) {
	return strconv.ParseInt(r.PathValue("id"), 10, 64)
}

func (h *Handler) handleUpdateWGAgent(w http.ResponseWriter, r *http.Request) {
	id, err := agentID(r)
	if err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, "invalid id")
		return
	}
	cur, err := h.db.GetWGAgent(id)
	if err != nil {
		middleware.ErrorResponse(w, http.StatusNotFound, "agent not found")
		return
	}
	in := agentInput{Name: cur.Name, Host: cur.Host, UDPPort: cur.UDPPort, WSPath: cur.WSPath}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8<<10)).Decode(&in); err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	in.Transport = cur.Transport
	if err := in.validate(false); err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, err.Error())
		return
	}
	enabled := cur.Enabled
	if in.Enabled != nil {
		enabled = *in.Enabled
	}
	catchAll := cur.CatchAll
	if in.CatchAll != nil {
		catchAll = *in.CatchAll
	}
	inUse := h.db.SharedAgentInUse()
	if err := h.db.UpdateWGAgent(id, in.Name, in.Host, in.UDPPort, in.WSPath, enabled, catchAll); err != nil {
		middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
		return
	}
	h.sharedAgentChanged(inUse)
	h.auditLog(r, "tunnel_agent_update", fmt.Sprintf("Tunnel agent %d saved (%s:%d, enabled %v)", id, in.Host, in.UDPPort, enabled))
	h.restartIfWG() // disabling closes the agent's ports and connections at once
	middleware.JSONResponse(w, http.StatusOK, h.wgResponse())
}

func (h *Handler) handleDeleteWGAgent(w http.ResponseWriter, r *http.Request) {
	id, err := agentID(r)
	if err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, "invalid id")
		return
	}
	a, err := h.db.GetWGAgent(id)
	if err != nil {
		middleware.ErrorResponse(w, http.StatusNotFound, "agent not found")
		return
	}
	inUse := h.db.SharedAgentInUse()
	if err := h.db.DeleteWGAgent(id); err != nil {
		middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
		return
	}
	h.sharedAgentChanged(inUse)
	_ = os.RemoveAll(filepath.Dir(h.agentPath(a)))
	h.builds.mu.Lock()
	delete(h.builds.jobs, agentJobKey(id))
	h.builds.mu.Unlock()
	h.auditLog(r, "tunnel_agent_delete", fmt.Sprintf("Tunnel agent %d deleted (%s)", id, a.Host))
	h.restartIfWG()
	middleware.JSONResponse(w, http.StatusOK, h.wgResponse())
}

// handleReconnectWGAgent makes CMDdy connect to one agent again without waiting.
func (h *Handler) handleReconnectWGAgent(w http.ResponseWriter, r *http.Request) {
	id, err := agentID(r)
	if err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, "invalid id")
		return
	}
	if _, err := h.db.GetWGAgent(id); err != nil {
		middleware.ErrorResponse(w, http.StatusNotFound, "agent not found")
		return
	}
	if !h.tunnel.ReconnectAgent(id) {
		middleware.ErrorResponse(w, http.StatusConflict, "the tunnel is not connecting to this agent: check that the tunnel is on, uses CMDdy Agent and the agent is enabled")
		return
	}
	h.auditLog(r, "tunnel_agent_reconnect", fmt.Sprintf("Tunnel agent %d reconnect requested", id))
	middleware.JSONResponse(w, http.StatusOK, h.wgResponse())
}

func agentJobKey(id int64) string { return strconv.FormatInt(id, 10) }

func (h *Handler) job(key string, create bool) *agentJob {
	h.builds.mu.Lock()
	defer h.builds.mu.Unlock()
	if h.builds.jobs == nil {
		h.builds.jobs = map[string]*agentJob{}
	}
	j := h.builds.jobs[key]
	if j == nil && create {
		j = &agentJob{}
		h.builds.jobs[key] = j
	}
	return j
}

// startJob runs build in the background unless the job is already running. finished gets
// its result.
func (h *Handler) startJob(key string, build func(j *agentJob) error, finished func(error)) bool {
	j := h.job(key, true)
	j.mu.Lock()
	if j.running {
		j.mu.Unlock()
		return false
	}
	j.running, j.err, j.done = true, "", time.Time{}
	j.log.Reset()
	j.mu.Unlock()
	go func() {
		err := build(j)
		j.mu.Lock()
		j.running, j.done = false, time.Now()
		if err != nil {
			j.err = err.Error()
		}
		j.mu.Unlock()
		if finished != nil {
			finished(err)
		}
	}()
	return true
}

// startAgentBuild builds a dedicated agent in the background (unless one is running).
func (h *Handler) startAgentBuild(id int64) bool {
	return h.startJob(agentJobKey(id), func(j *agentJob) error { return h.buildInstalledAgent(id, j) }, func(err error) {
		a, _ := h.db.GetWGAgent(id)
		if err != nil {
			h.notifyAgentBuild("Tunnels: agent build failed", fmt.Sprintf("Agent %s: %v", agentLabel(a), err))
		} else {
			h.notifyAgentBuild("Tunnels: agent built", fmt.Sprintf("Agent %s (%s) is ready to download and install.", agentLabel(a), a.OSArch))
		}
	})
}

func agentLabel(a models.WGAgent) string {
	if a.Name != "" {
		return a.Name
	}
	return a.Host
}

// agentConfig is an agent's side of the tunnel: compiled into a dedicated agent, exported
// as tunnel.json for a shared one.
func (h *Handler) agentConfig(a models.WGAgent) (portagent.Config, error) {
	iface, ok := h.db.GetWGInterface()
	if !ok {
		return portagent.Config{}, errors.New("the WireGuard interface does not exist")
	}
	clientPub, err := portagent.SSHPublicKey(a.SSHClientKey)
	if a.WebSocket() {
		return portagent.Config{Transport: portagent.TransportWebSocket, Port: a.UDPPort, HostKey: a.SSHHostKey, ClientKey: clientPub}, err
	}
	return portagent.Config{PrivateKey: a.PrivateKey, Address: a.TunnelIP, PeerKey: iface.PublicKey, PeerIP: iface.Address,
		Port: a.UDPPort, HostKey: a.SSHHostKey, ClientKey: clientPub}, err
}

func (h *Handler) buildInstalledAgent(id int64, out io.Writer) error {
	a, err := h.db.GetWGAgent(id)
	if err != nil {
		return err
	}
	cfg, err := h.agentConfig(a)
	if err != nil {
		return err
	}
	goos, goarch, _ := strings.Cut(a.OSArch, "-")
	path := h.agentPath(a)
	if err := h.plugins.BuildAgent(context.Background(), plugins.AgentBuild{GOOS: goos, GOARCH: goarch, Version: AppVersion,
		Config: portagent.EncodeConfig(cfg), Output: path, UPX: h.db.GetTunnelSettings().AgentUPX}, out); err != nil {
		return err
	}
	_ = os.Chmod(path, 0o600) // it holds the agent's keys
	return h.db.SetWGAgentBuilt(id, cfg.PeerKey, AppVersion, time.Now())
}

func (h *Handler) handleBuildWGAgent(w http.ResponseWriter, r *http.Request) {
	id, err := agentID(r)
	if err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, "invalid id")
		return
	}
	a, err := h.db.GetWGAgent(id)
	if err != nil {
		middleware.ErrorResponse(w, http.StatusNotFound, "agent not found")
		return
	}
	if a.Shared() {
		middleware.ErrorResponse(w, http.StatusBadRequest, "a shared agent has no build of its own: download its config instead")
		return
	}
	if h.startAgentBuild(id) {
		h.auditLog(r, "tunnel_agent_build", fmt.Sprintf("Tunnel agent %d build started", id))
	}
	h.handleWGAgentBuildStatus(w, r)
}

func (h *Handler) handleWGAgentBuildStatus(w http.ResponseWriter, r *http.Request) {
	id, err := agentID(r)
	if err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, "invalid id")
		return
	}
	h.writeJob(w, agentJobKey(id))
}

func (h *Handler) writeJob(w http.ResponseWriter, key string) {
	out := map[string]any{"running": false, "log": "", "error": "", "step": 0, "label": ""}
	if j := h.job(key, false); j != nil {
		j.mu.Lock()
		text := j.log.String()
		out["running"], out["log"], out["error"] = j.running, text, j.err
		if !j.done.IsZero() {
			out["done"] = j.done
		}
		j.mu.Unlock()
		out["step"], out["label"] = plugins.AgentBuildProgress(text)
	}
	middleware.JSONResponse(w, http.StatusOK, out)
}

func (h *Handler) handleDownloadWGAgent(w http.ResponseWriter, r *http.Request) {
	id, err := agentID(r)
	if err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, "invalid id")
		return
	}
	a, err := h.db.GetWGAgent(id)
	if errors.Is(err, database.ErrNotFound) {
		middleware.ErrorResponse(w, http.StatusNotFound, "agent not found")
		return
	}
	if h.sendAgentFile(w, h.agentPath(a), agentFileName(a.OSArch), "this agent has not been built yet: build it first") {
		h.auditLog(r, "tunnel_agent_download", fmt.Sprintf("Tunnel agent %d downloaded", id))
	}
}

// sendAgentFile sends a built agent as a download and reports whether it exists.
func (h *Handler) sendAgentFile(w http.ResponseWriter, path, name, missing string) bool {
	f, err := os.Open(path) // #nosec G304 -- a path inside the agents folder
	if err != nil {
		middleware.ErrorResponse(w, http.StatusNotFound, missing)
		return false
	}
	defer f.Close()
	attachment(w, "application/octet-stream", name)
	_, _ = io.Copy(w, f)
	return true
}

func attachment(w http.ResponseWriter, contentType, name string) {
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, name))
	w.Header().Set("Cache-Control", "no-store")
}

// ---------- Shared agents ----------

// handleExportWGAgent downloads a shared agent's tunnel.json, imported on the server with
// cmddy-port-agent --import. It holds the agent's private keys.
func (h *Handler) handleExportWGAgent(w http.ResponseWriter, r *http.Request) {
	id, err := agentID(r)
	if err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, "invalid id")
		return
	}
	a, err := h.db.GetWGAgent(id)
	if err != nil {
		middleware.ErrorResponse(w, http.StatusNotFound, "agent not found")
		return
	}
	if !a.Shared() {
		middleware.ErrorResponse(w, http.StatusBadRequest, "a dedicated agent has its config compiled in: download the agent instead")
		return
	}
	cfg, err := h.agentConfig(a)
	if err != nil {
		middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
		return
	}
	name, _ := os.Hostname()
	if name == "" {
		name = "cmddy"
	}
	b, err := json.MarshalIndent(portagent.TunnelFile{Version: portagent.FileVersion,
		TunnelEntry: portagent.TunnelEntry{Name: name, Config: cfg}}, "", "  ")
	if err != nil {
		middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
		return
	}
	if err := h.db.SetWGAgentBuilt(id, cfg.PeerKey, "", time.Now()); err != nil {
		middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
		return
	}
	h.auditLog(r, "tunnel_agent_export", fmt.Sprintf("Tunnel agent %d config downloaded", id))
	if a.OutOfSync(cfg.PeerKey) {
		h.restartIfWG() // it can connect again once the config is imported
	}
	attachment(w, "application/json", "tunnel.json")
	_, _ = w.Write(append(b, '\n'))
}

// sharedPlatform reads the platform of a shared agent request ("" = answered with an error).
func sharedPlatform(w http.ResponseWriter, r *http.Request) string {
	p := r.PathValue("platform")
	if !models.ValidWGAgentOSArch(p) {
		middleware.ErrorResponse(w, http.StatusBadRequest, "choose the agent's OS and architecture")
		return ""
	}
	return p
}

// handleBuildSharedAgent prepares the generic agent for a platform. It is the same cached
// build the SSH-controlled type uses, so it is often there already.
func (h *Handler) handleBuildSharedAgent(w http.ResponseWriter, r *http.Request) {
	p := sharedPlatform(w, r)
	if p == "" {
		return
	}
	h.startJob("shared-"+p, func(j *agentJob) error {
		_, err := h.cachedAgent(context.Background(), p, func(format string, a ...any) { fmt.Fprintf(j, format+"\n", a...) })
		return err
	}, nil)
	h.writeJob(w, "shared-"+p)
}

func (h *Handler) handleSharedAgentBuildStatus(w http.ResponseWriter, r *http.Request) {
	if p := sharedPlatform(w, r); p != "" {
		h.writeJob(w, "shared-"+p)
	}
}

func (h *Handler) handleDownloadSharedAgent(w http.ResponseWriter, r *http.Request) {
	p := sharedPlatform(w, r)
	if p == "" {
		return
	}
	if h.sendAgentFile(w, h.cachedAgentPath(p), agentFileName(p), "this agent has not been built yet: build it first") {
		h.auditLog(r, "tunnel_agent_download", fmt.Sprintf("Shared port agent for %s downloaded", p))
	}
}
