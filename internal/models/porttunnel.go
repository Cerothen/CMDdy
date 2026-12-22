package models

import "time"

// DefaultWGSubnet is the tunnel subnet of a new WireGuard interface.
const DefaultWGSubnet = "172.27.232.0/24"

// WGInterface is CMDdy's own WireGuard interface shared by the WireGuard tunnel modes.
type WGInterface struct {
	PublicKey string    `json:"public_key"`
	Subnet    string    `json:"subnet"`
	Address   string    `json:"address"` // CMDdy's tunnel IP (first host of Subnet)
	CreatedAt time.Time `json:"created_at"`
	// PrivateKey is sealed in the database and never sent to the browser.
	PrivateKey string `json:"-"`
}

// WGAgentOSArch are the platforms a cmddy-port-agent can be built for.
var WGAgentOSArch = []string{"linux-amd64", "linux-arm64", "linux-arm", "linux-386", "linux-mips", "linux-mipsle", "linux-riscv64",
	"windows-amd64", "windows-arm64", "darwin-arm64", "darwin-amd64", "freebsd-amd64", "freebsd-arm64"}

// ValidWGAgentOSArch reports whether s is one of WGAgentOSArch.
func ValidWGAgentOSArch(s string) bool {
	for _, x := range WGAgentOSArch {
		if x == s {
			return true
		}
	}
	return false
}

// Agent kinds (WGAgent.Kind).
const (
	AgentDedicated = "dedicated" // built for this CMDdy, with its keys compiled in
	AgentShared    = "shared"    // a generic agent serving several CMDdy instances from a config file
)

// Agent connection types (WGAgent.Transport).
const (
	AgentWireGuard = "wireguard" // UDP; carries TCP and UDP
	AgentWebSocket = "websocket" // HTTPS over TCP; carries TCP
)

// WGAgent is one installed cmddy-port-agent (CMDdy Agent mode).
type WGAgent struct {
	ID   int64  `json:"id"`
	Name string `json:"name"`
	Kind string `json:"kind"`
	// Transport is how CMDdy connects to the agent; WSPath is the URL path of a WebSocket.
	Transport string `json:"transport"`
	WSPath    string `json:"ws_path"`
	// CatchAll sends this CMDdy the shared agent's web traffic no instance has a hostname for.
	CatchAll bool   `json:"catch_all"`
	OSArch   string `json:"os_arch"` // "" for a shared agent
	Host     string `json:"host"`
	UDPPort  int    `json:"udp_port"` // the port CMDdy connects to: UDP for WireGuard, TCP for WebSocket
	TunnelIP string `json:"tunnel_ip"`
	Enabled  bool   `json:"enabled"`
	// PublicKey is the agent's WireGuard public key.
	PublicKey string `json:"public_key"`
	// ServerKey is CMDdy's interface public key in the agent's last build or exported config.
	ServerKey    string    `json:"server_key"`
	BuiltAt      time.Time `json:"built_at"`
	AgentVersion string    `json:"agent_version"`
	CreatedAt    time.Time `json:"created_at"`
	// Sealed in the database, never sent to the browser.
	PrivateKey   string `json:"-"`
	SSHHostKey   string `json:"-"` // the agent's SSH host key (PEM)
	SSHClientKey string `json:"-"` // the key CMDdy logs in to the agent with (PEM)
}

// Shared reports whether several CMDdy instances use the agent.
func (a WGAgent) Shared() bool { return a.Kind == AgentShared }

// WebSocket reports whether CMDdy connects to the agent over a WebSocket.
func (a WGAgent) WebSocket() bool { return a.Transport == AgentWebSocket }

// OutOfSync reports whether the agent was built for another CMDdy interface key. A
// WebSocket agent doesn't use the interface.
func (a WGAgent) OutOfSync(ifacePub string) bool {
	return !a.WebSocket() && a.ServerKey != "" && a.ServerKey != ifacePub
}
