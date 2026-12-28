package models

import "github.com/Cerothen/CMDdy/internal/logfile"

// TunnelForward is one port the remote SSH server listens on and sends down the tunnel.
type TunnelForward struct {
	// RemoteBind is the address on the remote host ("0.0.0.0" = every interface, which needs
	// GatewayPorts on the server; "127.0.0.1" = only the remote host itself).
	RemoteBind string `json:"remote_bind"`
	RemotePort int    `json:"remote_port"`
	LocalPort  int    `json:"local_port"`
	Note       string `json:"note"`
	// Protocol is "tcp" or "udp"; UDP needs a WireGuard client.
	Protocol string `json:"protocol"`
	// DestHost is the local destination address ("" = 127.0.0.1, where Caddy listens).
	DestHost string `json:"dest_host"`
	// Agents are the WireGuard agents that open this port (none = every agent).
	Agents []int64 `json:"agents"`
}

// Loopback reports whether the forward goes to a TCP port on this machine's loopback,
// where Caddy can read the visitor's address from a PROXY header.
func (f TunnelForward) Loopback() bool { return f.Local() && f.Protocol != "udp" }

// Local reports whether the forward goes to this machine's loopback.
func (f TunnelForward) Local() bool {
	switch f.DestHost {
	case "", "127.0.0.1", "::1", "localhost":
		return true
	}
	return false
}

// ForAgent reports whether agent id opens this forward.
func (f TunnelForward) ForAgent(id int64) bool {
	if len(f.Agents) == 0 {
		return true
	}
	for _, a := range f.Agents {
		if a == id {
			return true
		}
	}
	return false
}

// Tunnel clients (TunnelSettings.Client).
const (
	TunnelBuiltin = "builtin"  // CMDdy's own SSH client (TCP)
	TunnelWGSSH   = "wg_ssh"   // WireGuard agent started over SSH for each connection (TCP and UDP)
	TunnelWGAgent = "wg_agent" // installed cmddy-port-agent services (TCP and UDP)
	TunnelOpenSSH = "openssh"  // the OpenSSH ssh program (TCP)
	TunnelPlink   = "plink"    // PuTTY's plink program (TCP)
	// TunnelSystem is the old "system client" choice: plink on Windows when present, else OpenSSH.
	TunnelSystem = "system"
)

// WireGuard reports whether the client is one of the WireGuard modes.
func (s TunnelSettings) WireGuard() bool {
	return s.Client == TunnelWGSSH || s.Client == TunnelWGAgent
}

// External reports whether the client is a separate SSH program.
func (s TunnelSettings) External() bool {
	return s.Client == TunnelOpenSSH || s.Client == TunnelPlink || s.Client == TunnelSystem
}

// TunnelSettings configures the SSH reverse tunnel that brings Caddy's ports in from a
// remote host with a public address.
type TunnelSettings struct {
	Enabled  bool   `json:"enabled"`
	Host     string `json:"host"`
	Port     int    `json:"port"`
	User     string `json:"user"`
	Auth     string `json:"auth"` // key or password
	KeyFile  string `json:"key_file"`
	Password string `json:"password"`
	// HostKey is the server's key fingerprint (remembered on the first connection).
	HostKey  string          `json:"host_key"`
	Forwards []TunnelForward `json:"forwards"`
	// KeepAliveSec: SSH keep-alive interval; the connection is dropped after 3 missed replies.
	KeepAliveSec int `json:"keepalive_sec"`
	// Probe: every ProbeSec seconds send a round trip down the tunnel and back through
	// the check port; after ProbeFailures failures in a row the tunnel is restarted.
	Probe bool `json:"probe"`
	// ProbeHost is no longer used (checks never leave the tunnel); kept so old settings load.
	ProbeHost string `json:"probe_host,omitempty"`
	// CheckPort is the port on the server's loopback (127.0.0.1) that leads to the echo
	// service the health checks use.
	CheckPort     int `json:"check_port"`
	ProbeSec      int `json:"probe_sec"`
	ProbeFailures int `json:"probe_failures"`
	RetrySec      int `json:"retry_sec"`
	// Client: "builtin" (CMDdy's own SSH client, which can pass each visitor's
	// address to Caddy) or "system" (OpenSSH, or plink.exe on Windows).
	Client string `json:"client"`
	// Cipher is the SSH cipher preferred: "auto" picks AES-GCM when the CPU has AES
	// instructions and ChaCha20-Poly1305 when it doesn't (for example a Raspberry Pi 4).
	Cipher string `json:"cipher"`
	// LatencyAlertMs sends a notification when the round trip through the tunnel stays
	// above this many milliseconds (0 = off).
	LatencyAlertMs int `json:"latency_alert_ms"`
	// PassClientIP sends Caddy a PROXY protocol header with the visitor's address (built-in
	// client only), so Caddy sees the real client IP instead of 127.0.0.1.
	PassClientIP bool `json:"pass_client_ip"`
	// LogFormat also writes the tunnel's log to logs/cmddy/tunnel.log in the data folder:
	// "off", "standard" or "json".
	LogFormat string `json:"log_format"`
	// LogToFile is the on/off setting from before LogFormat, read from old settings only.
	LogToFile bool `json:"log_to_file,omitempty"`
	// WGPort is the UDP port the SSH-controlled WireGuard agent listens on when the
	// SSH port number can't be used for UDP on the remote host.
	WGPort int `json:"wg_port"`
	// AgentUPX compresses built agents with upx when it is installed.
	AgentUPX bool `json:"agent_upx"`
}

// DefaultWGPort is the fallback UDP port of the SSH-controlled WireGuard agent.
const DefaultWGPort = 51820

// PassesClientIP reports whether visitors' addresses reach Caddy through the tunnel.
func (s TunnelSettings) PassesClientIP() bool {
	return s.Enabled && (s.Client == TunnelBuiltin || s.WireGuard()) && s.PassClientIP
}

// TunnelCiphers are the cipher choices offered for the tunnel (besides "auto").
var TunnelCiphers = []string{"aes128-gcm@openssh.com", "aes256-gcm@openssh.com", "chacha20-poly1305@openssh.com", "aes128-ctr"}

// ValidTunnelCipher reports whether c is "auto" or one of TunnelCiphers.
func ValidTunnelCipher(c string) bool {
	if c == "auto" {
		return true
	}
	for _, x := range TunnelCiphers {
		if x == c {
			return true
		}
	}
	return false
}

// DefaultTunnelCheckPort is the default server loopback port for the tunnel health check.
const DefaultTunnelCheckPort = 37583

// DefaultTunnelSettings returns the defaults: off, HTTP and HTTPS forwarded.
func DefaultTunnelSettings() TunnelSettings {
	return TunnelSettings{Port: 22, Auth: "key", WGPort: DefaultWGPort, Client: "builtin", Cipher: "auto", PassClientIP: true, KeepAliveSec: 15, Probe: true, CheckPort: DefaultTunnelCheckPort, ProbeSec: 30, ProbeFailures: 3, RetrySec: 5,
		Forwards: []TunnelForward{{RemoteBind: "0.0.0.0", RemotePort: 80, LocalPort: 80, Note: "HTTP", Protocol: "tcp"}, {RemoteBind: "0.0.0.0", RemotePort: 443, LocalPort: 443, Note: "HTTPS", Protocol: "tcp"}}}
}

// Normalized fills in defaults.
func (s TunnelSettings) Normalized() TunnelSettings {
	d := DefaultTunnelSettings()
	if s.Port <= 0 || s.Port > 65535 {
		s.Port = d.Port
	}
	if s.Auth != "password" {
		s.Auth = "key"
	}
	if !ValidTunnelCipher(s.Cipher) {
		s.Cipher = "auto"
	}
	if s.LatencyAlertMs < 0 {
		s.LatencyAlertMs = 0
	}
	switch s.Client {
	case TunnelWGSSH, TunnelWGAgent, TunnelOpenSSH, TunnelPlink, TunnelSystem:
	default:
		s.Client = TunnelBuiltin
	}
	if s.WGPort <= 0 || s.WGPort > 65535 {
		s.WGPort = DefaultWGPort
	}
	if s.KeepAliveSec <= 0 {
		s.KeepAliveSec = d.KeepAliveSec
	}
	if s.CheckPort <= 0 || s.CheckPort > 65535 {
		s.CheckPort = d.CheckPort
	}
	if s.ProbeSec < 5 {
		s.ProbeSec = d.ProbeSec
	}
	if s.ProbeFailures <= 0 {
		s.ProbeFailures = d.ProbeFailures
	}
	if s.RetrySec <= 0 {
		s.RetrySec = d.RetrySec
	}
	if !logfile.ValidFormat(s.LogFormat) {
		s.LogFormat = logfile.Off
		if s.LogToFile {
			s.LogFormat = logfile.Standard
		}
	}
	s.LogToFile = false
	if s.Forwards == nil {
		s.Forwards = []TunnelForward{}
	}
	for i := range s.Forwards {
		if s.Forwards[i].Protocol != "udp" {
			s.Forwards[i].Protocol = "tcp"
		}
		if s.Forwards[i].Agents == nil {
			s.Forwards[i].Agents = []int64{}
		}
	}
	return s
}
