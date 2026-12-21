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
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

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
	jobs map[int64]*agentJob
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
		AgentBinary: h.cachedAgent,
	}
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

// cachedAgent returns the SSH-controlled agent for a platform, building it once per
// CMDdy version and agent source.
func (h *Handler) cachedAgent(ctx context.Context, osArch string, logf func(string, ...any)) (string, error) {
	goos, goarch, ok := strings.Cut(osArch, "-")
	if !ok || !models.ValidWGAgentOSArch(osArch) {
		return "", fmt.Errorf("unknown platform %q", osArch)
	}
	h.builds.cacheMu.Lock()
	defer h.builds.cacheMu.Unlock()
	key := h.plugins.AgentSourceHash() + "-" + safeName(AppVersion)
	dir := filepath.Join(h.agentDir(), "cache", key)
	out := filepath.Join(dir, "cmddy-port-agent-"+osArch)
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
		h.notifyAgentBuild("Port tunnel: agent build failed", fmt.Sprintf("Building the agent for %s failed: %v", osArch, err))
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
		if j := h.job(a.ID, false); j != nil {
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
}

func (in *agentInput) validate(create bool) error {
	in.Name, in.Host = strings.TrimSpace(in.Name), strings.TrimSpace(in.Host)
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
		return errors.New("the UDP port must be 1-65535")
	}
	if create && !models.ValidWGAgentOSArch(in.OSArch) {
		return errors.New("choose the agent's OS and architecture")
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
	a, err := h.db.CreateWGAgent(models.WGAgent{Name: in.Name, OSArch: in.OSArch, Host: in.Host, UDPPort: in.UDPPort, Enabled: in.Enabled == nil || *in.Enabled,
		PrivateKey: priv, PublicKey: pub, SSHHostKey: hostKey, SSHClientKey: clientKey})
	if err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, err.Error())
		return
	}
	h.auditLog(r, "tunnel_agent_create", fmt.Sprintf("Port tunnel agent %d added (%s, %s:%d)", a.ID, a.OSArch, a.Host, a.UDPPort))
	h.startAgentBuild(a.ID)
	h.restartIfWG()
	middleware.JSONResponse(w, http.StatusOK, h.wgResponse())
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
	in := agentInput{Name: cur.Name, Host: cur.Host, UDPPort: cur.UDPPort}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8<<10)).Decode(&in); err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	if err := in.validate(false); err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, err.Error())
		return
	}
	enabled := cur.Enabled
	if in.Enabled != nil {
		enabled = *in.Enabled
	}
	if err := h.db.UpdateWGAgent(id, in.Name, in.Host, in.UDPPort, enabled); err != nil {
		middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
		return
	}
	h.auditLog(r, "tunnel_agent_update", fmt.Sprintf("Port tunnel agent %d saved (%s:%d, enabled %v)", id, in.Host, in.UDPPort, enabled))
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
	if err := h.db.DeleteWGAgent(id); err != nil {
		middleware.ErrorResponse(w, http.StatusInternalServerError, err.Error())
		return
	}
	_ = os.RemoveAll(filepath.Dir(h.agentPath(a)))
	h.builds.mu.Lock()
	delete(h.builds.jobs, id)
	h.builds.mu.Unlock()
	h.auditLog(r, "tunnel_agent_delete", fmt.Sprintf("Port tunnel agent %d deleted (%s)", id, a.Host))
	h.restartIfWG()
	middleware.JSONResponse(w, http.StatusOK, h.wgResponse())
}

func (h *Handler) job(id int64, create bool) *agentJob {
	h.builds.mu.Lock()
	defer h.builds.mu.Unlock()
	if h.builds.jobs == nil {
		h.builds.jobs = map[int64]*agentJob{}
	}
	j := h.builds.jobs[id]
	if j == nil && create {
		j = &agentJob{}
		h.builds.jobs[id] = j
	}
	return j
}

// startAgentBuild builds an installed agent in the background (unless one is running).
func (h *Handler) startAgentBuild(id int64) bool {
	j := h.job(id, true)
	j.mu.Lock()
	if j.running {
		j.mu.Unlock()
		return false
	}
	j.running, j.err, j.done = true, "", time.Time{}
	j.log.Reset()
	j.mu.Unlock()
	go func() {
		err := h.buildInstalledAgent(id, j)
		j.mu.Lock()
		j.running, j.done = false, time.Now()
		if err != nil {
			j.err = err.Error()
		}
		j.mu.Unlock()
		a, _ := h.db.GetWGAgent(id)
		if err != nil {
			h.notifyAgentBuild("Port tunnel: agent build failed", fmt.Sprintf("Agent %s: %v", agentLabel(a), err))
		} else {
			h.notifyAgentBuild("Port tunnel: agent built", fmt.Sprintf("Agent %s (%s) is ready to download and install.", agentLabel(a), a.OSArch))
		}
	}()
	return true
}

func agentLabel(a models.WGAgent) string {
	if a.Name != "" {
		return a.Name
	}
	return a.Host
}

func (h *Handler) buildInstalledAgent(id int64, out io.Writer) error {
	a, err := h.db.GetWGAgent(id)
	if err != nil {
		return err
	}
	iface, ok := h.db.GetWGInterface()
	if !ok {
		return errors.New("the WireGuard interface does not exist")
	}
	clientPub, err := portagent.SSHPublicKey(a.SSHClientKey)
	if err != nil {
		return err
	}
	cfg := portagent.Config{PrivateKey: a.PrivateKey, Address: a.TunnelIP, PeerKey: iface.PublicKey, PeerIP: iface.Address,
		Port: a.UDPPort, HostKey: a.SSHHostKey, ClientKey: clientPub}
	goos, goarch, _ := strings.Cut(a.OSArch, "-")
	path := h.agentPath(a)
	if err := h.plugins.BuildAgent(context.Background(), plugins.AgentBuild{GOOS: goos, GOARCH: goarch, Version: AppVersion,
		Config: portagent.EncodeConfig(cfg), Output: path, UPX: h.db.GetTunnelSettings().AgentUPX}, out); err != nil {
		return err
	}
	_ = os.Chmod(path, 0o600) // it holds the agent's keys
	return h.db.SetWGAgentBuilt(id, iface.PublicKey, AppVersion, time.Now())
}

func (h *Handler) handleBuildWGAgent(w http.ResponseWriter, r *http.Request) {
	id, err := agentID(r)
	if err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, "invalid id")
		return
	}
	if _, err := h.db.GetWGAgent(id); err != nil {
		middleware.ErrorResponse(w, http.StatusNotFound, "agent not found")
		return
	}
	if h.startAgentBuild(id) {
		h.auditLog(r, "tunnel_agent_build", fmt.Sprintf("Port tunnel agent %d build started", id))
	}
	h.handleWGAgentBuildStatus(w, r)
}

func (h *Handler) handleWGAgentBuildStatus(w http.ResponseWriter, r *http.Request) {
	id, err := agentID(r)
	if err != nil {
		middleware.ErrorResponse(w, http.StatusBadRequest, "invalid id")
		return
	}
	out := map[string]any{"running": false, "log": "", "error": "", "step": 0, "label": ""}
	if j := h.job(id, false); j != nil {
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
	p := h.agentPath(a)
	f, err := os.Open(p)
	if err != nil {
		middleware.ErrorResponse(w, http.StatusNotFound, "this agent has not been built yet: build it first")
		return
	}
	defer f.Close()
	h.auditLog(r, "tunnel_agent_download", fmt.Sprintf("Port tunnel agent %d downloaded", id))
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, agentFileName(a.OSArch)))
	w.Header().Set("Cache-Control", "no-store")
	_, _ = io.Copy(w, f)
}
