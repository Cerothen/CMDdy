package portagent

import (
	"encoding/base64"
	"encoding/json"
	"errors"
)

// MTU of the WireGuard interfaces on both ends.
const MTU = 1280

// Keepalive is the WireGuard persistent keepalive CMDdy sends (seconds).
const Keepalive = 25

// SSHPort is the port of the agent's control SSH server on its tunnel address.
const SSHPort = 22

// Forward is one public port the agent opens. Connections are sent through the tunnel
// to CMDdy's tunnel address on VPort, which CMDdy maps to the local destination.
type Forward struct {
	ID    int    `json:"id"`
	Proto string `json:"proto"` // tcp or udp
	Bind  string `json:"bind"`  // "" or 0.0.0.0 = every address
	Port  int    `json:"port"`
	VPort int    `json:"vport"`
	// ByHost shares the port between the CMDdy instances of an agent: each connection
	// goes to the one that serves its hostname (TLS or QUIC server name, HTTP Host).
	// Hosts are the names this CMDdy serves; Default also sends it unmatched traffic.
	ByHost  bool     `json:"by_host,omitempty"`
	Hosts   []string `json:"hosts,omitempty"`
	Default bool     `json:"default,omitempty"`
}

// Spec is what the SSH-controlled agent reads from its standard input.
type Spec struct {
	PrivateKey string `json:"private_key"` // the agent's WireGuard key (base64)
	Address    string `json:"address"`     // the agent's tunnel IP
	PeerKey    string `json:"peer_key"`    // CMDdy's public key
	PeerIP     string `json:"peer_ip"`     // CMDdy's tunnel IP
	// Ports are the UDP ports to try for WireGuard, in order.
	Ports    []int     `json:"ports"`
	Forwards []Forward `json:"forwards"`
}

// Config is one CMDdy's tunnel on an installed agent: compiled into a dedicated agent, or
// an entry of a shared agent's config file.
type Config struct {
	// Transport is how CMDdy connects ("" = WireGuard). WebSocket needs only the SSH keys.
	Transport  string `json:"transport,omitempty"`
	PrivateKey string `json:"private_key,omitempty"`
	Address    string `json:"address,omitempty"`
	PeerKey    string `json:"peer_key,omitempty"`
	PeerIP     string `json:"peer_ip,omitempty"`
	Port       int    `json:"port"` // default port: UDP for WireGuard, TCP for WebSocket
	// HostKey is the agent's SSH host key (PEM); ClientKey is the authorized_keys line
	// CMDdy logs in with.
	HostKey   string `json:"host_key"`
	ClientKey string `json:"client_key"`
}

// WebSocket reports whether CMDdy connects over a WebSocket.
func (c Config) WebSocket() bool { return c.Transport == TransportWebSocket }

// Key identifies the tunnel among others on an agent: its private key.
func (c Config) Key() string {
	if c.WebSocket() {
		return c.HostKey
	}
	return c.PrivateKey
}

// PublicID is a public name of the tunnel, for lists and --remove.
func (c Config) PublicID() string {
	if c.WebSocket() {
		id, _ := AgentID(c.HostKey)
		return id
	}
	pub, _ := WGPublicKey(c.PrivateKey)
	return pub
}

// EncodeConfig turns c into the string placed in the agent binary at build time.
func EncodeConfig(c Config) string {
	b, _ := json.Marshal(c)
	return base64.RawURLEncoding.EncodeToString(b)
}

// DecodeConfig reads a compiled-in configuration.
func DecodeConfig(s string) (Config, error) {
	var c Config
	if s == "" {
		return c, errors.New("no configuration is compiled into this agent")
	}
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		return c, err
	}
	err = json.Unmarshal(b, &c)
	return c, err
}

// ForwardStatus reports whether the agent could open a forward.
type ForwardStatus struct {
	ID    int    `json:"id"`
	OK    bool   `json:"ok"`
	Error string `json:"error,omitempty"`
	// Skipped is set by CMDdy for a UDP port, which a WebSocket agent is not asked to open.
	Skipped bool `json:"skipped,omitempty"`
	// Conflicts are hostnames another CMDdy on the agent already serves; Denied are those
	// the agent's allow_hosts leaves out. "*" stands for unmatched traffic.
	Conflicts []string `json:"conflicts,omitempty"`
	Denied    []string `json:"denied,omitempty"`
}

// Event is one line of JSON the agent writes to CMDdy.
type Event struct {
	Event    string          `json:"event"` // ready, forwards, health, error
	Version  string          `json:"version,omitempty"`
	OS       string          `json:"os,omitempty"`
	WGPort   int             `json:"wg_port,omitempty"`
	Forwards []ForwardStatus `json:"forwards,omitempty"`
	Uptime   int64           `json:"uptime,omitempty"`
	Error    string          `json:"error,omitempty"`
}
