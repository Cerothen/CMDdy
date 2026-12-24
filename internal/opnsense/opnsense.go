// Package opnsense reads what the CMDdy page in OPNsense (Services > CMDdy) decided about
// the web ports: Caddy's main ports and the LAN-only host in front of the OPNsense web GUI.
//
// The file is written by root next to config.yaml, in a folder CMDdy can't write to, so
// neither can be changed from CMDdy while the option is on.
package opnsense

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
)

// FileName is the name of the file in the folder of config.yaml.
const FileName = "opnsense.json"

// WebPorts are the settings in the file.
type WebPorts struct {
	HTTPPort  int `json:"http_port"`
	HTTPSPort int `json:"https_port"`
	GUI       GUI `json:"gui"`
}

// GUI describes the OPNsense web GUI and who may reach it through Caddy.
type GUI struct {
	Scheme string `json:"scheme"` // https or http
	Port   int    `json:"port"`   // where the GUI listens now
	// Addresses are the firewall's own addresses on the chosen interfaces. The GUI
	// answers only connections made to one of them.
	Addresses []netip.Addr `json:"addresses"`
	// Networks are those interfaces' networks: only visitors in them reach the GUI.
	Networks []netip.Prefix `json:"networks"`
	// AllowSelf also lets in connections the firewall makes to its own LAN address, as
	// some VPNs (Tailscale) do for their visitors.
	AllowSelf bool `json:"allow_self"`
}

// Load reads the file from the folder of config.yaml. It returns nil when there is none.
func Load(configFile string) (*WebPorts, error) {
	if configFile == "" {
		return nil, nil
	}
	b, err := os.ReadFile(filepath.Join(filepath.Dir(configFile), FileName))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var w WebPorts
	if err := json.Unmarshal(b, &w); err != nil {
		return nil, fmt.Errorf("%s: %w", FileName, err)
	}
	if err := w.check(); err != nil {
		return nil, fmt.Errorf("%s: %w", FileName, err)
	}
	return &w, nil
}

func (w *WebPorts) check() error {
	seen := map[int]bool{}
	for _, p := range []int{w.HTTPPort, w.HTTPSPort, w.GUI.Port} {
		if p < 1 || p > 65535 {
			return fmt.Errorf("port %d is not between 1 and 65535", p)
		}
		if seen[p] {
			return fmt.Errorf("port %d is used twice", p)
		}
		seen[p] = true
	}
	if w.GUI.Scheme != "https" && w.GUI.Scheme != "http" {
		return fmt.Errorf("unknown GUI scheme %q", w.GUI.Scheme)
	}
	for i, a := range w.GUI.Addresses {
		if a = a.Unmap(); !a.IsValid() || a.Zone() != "" || a.IsUnspecified() || a.IsLoopback() {
			return fmt.Errorf("%q can't be a LAN address", a)
		}
		w.GUI.Addresses[i] = a
	}
	for i, n := range w.GUI.Networks {
		if !n.IsValid() || n.Bits() == 0 {
			return fmt.Errorf("%q can't be a LAN network", n)
		}
		w.GUI.Networks[i] = n.Masked()
	}
	return nil
}
