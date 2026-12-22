package portagent

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// FileVersion is the format of config.json and tunnel.json.
const FileVersion = 1

// File is a shared agent's config file: one port and the CMDdy instances using it.
type File struct {
	Version int           `json:"version"`
	Port    int           `json:"port"`
	Tunnels []TunnelEntry `json:"tunnels"`
}

// TunnelEntry is one CMDdy in a config file.
type TunnelEntry struct {
	Name string `json:"name"`
	Config
	// AllowHosts limits the hostnames this CMDdy may serve (empty = any). Set by the
	// agent's owner.
	AllowHosts []string `json:"allow_hosts,omitempty"`
}

// TunnelFile is the tunnel.json CMDdy exports for --import.
type TunnelFile struct {
	Version int `json:"version"`
	TunnelEntry
}

// Label names the tunnel in messages.
func (t TunnelEntry) Label() string {
	if t.Name != "" {
		return t.Name
	}
	return t.Address
}

func (t TunnelEntry) check() error {
	switch t.Transport {
	case TransportWebSocket:
		_, err := AgentID(t.HostKey)
		if err == nil && t.ClientKey == "" {
			err = errors.New("the SSH keys are missing")
		}
		return err
	case "", TransportWireGuard:
	default:
		return fmt.Errorf("unknown connection type %q: update the agent", t.Transport)
	}
	_, err1 := WGPublicKey(t.PrivateKey)
	_, err2 := decodeKey(t.PeerKey)
	_, err3 := netip.ParseAddr(t.Address)
	_, err4 := netip.ParseAddr(t.PeerIP)
	if t.HostKey == "" || t.ClientKey == "" {
		return errors.New("the SSH keys are missing")
	}
	return errors.Join(err1, err2, err3, err4)
}

func checkVersion(v int, what string) error {
	if v != FileVersion {
		return fmt.Errorf("%s has format version %d; this agent reads version %d", what, v, FileVersion)
	}
	return nil
}

// LoadFile reads and checks a config file. A tunnel.json exported by CMDdy works too, as a
// config with that one tunnel.
func LoadFile(path string) (File, error) {
	var f File
	b, err := os.ReadFile(path) // #nosec G304 -- the path is the agent owner's --config
	if err != nil {
		return f, err
	}
	if err := json.Unmarshal(b, &f); err != nil {
		return f, fmt.Errorf("%s: %w", path, err)
	}
	if err := checkVersion(f.Version, path); err != nil {
		return f, err
	}
	if f.Port < 1 || f.Port > 65535 {
		return f, fmt.Errorf("%s: port %d is not 1-65535", path, f.Port)
	}
	if f.Tunnels == nil {
		var t TunnelEntry
		if err := json.Unmarshal(b, &t); err != nil {
			return f, fmt.Errorf("%s: %w", path, err)
		}
		if t.Key() != "" {
			f.Tunnels = []TunnelEntry{t}
		}
	}
	seen := map[string]bool{}
	for _, t := range f.Tunnels {
		if err := t.check(); err != nil {
			return f, fmt.Errorf("%s: tunnel %s: %w", path, t.Label(), err)
		}
		if seen[t.Key()] {
			return f, fmt.Errorf("%s: tunnel %s is listed twice", path, t.Label())
		}
		seen[t.Key()] = true
	}
	return f, nil
}

// LoadTunnel reads a tunnel.json exported by CMDdy.
func LoadTunnel(path string) (TunnelEntry, error) {
	var t TunnelFile
	b, err := os.ReadFile(path) // #nosec G304 -- the path is the agent owner's --import
	if err != nil {
		return t.TunnelEntry, err
	}
	if err := json.Unmarshal(b, &t); err != nil {
		return t.TunnelEntry, fmt.Errorf("%s: %w", path, err)
	}
	if err := checkVersion(t.Version, path); err != nil {
		return t.TunnelEntry, err
	}
	if err := t.check(); err != nil {
		return t.TunnelEntry, fmt.Errorf("%s is not a tunnel exported by CMDdy: %w", path, err)
	}
	return t.TunnelEntry, nil
}

// Import adds t, or updates the entry with the same agent key (its allow_hosts are kept).
func (f *File) Import(t TunnelEntry) (updated bool) {
	for i, x := range f.Tunnels {
		if x.Key() == t.Key() {
			if len(t.AllowHosts) == 0 {
				t.AllowHosts = x.AllowHosts
			}
			f.Tunnels[i] = t
			return true
		}
	}
	f.Tunnels = append(f.Tunnels, t)
	return false
}

// Remove deletes the tunnel with a name or tunnel key (public key prefix).
func (f *File) Remove(name string) error {
	var hits []int
	for i, t := range f.Tunnels {
		if strings.EqualFold(t.Name, name) || (len(name) >= 8 && strings.HasPrefix(t.PublicID(), name)) {
			hits = append(hits, i)
		}
	}
	switch len(hits) {
	case 0:
		return fmt.Errorf("no tunnel is named %q (see --list)", name)
	case 1:
		f.Tunnels = slices.Delete(f.Tunnels, hits[0], hits[0]+1)
		return nil
	}
	return fmt.Errorf("%d tunnels are named %q: use the key shown by --list instead", len(hits), name)
}

// Save writes the config file, readable by its owner only (or keeping the owner and mode
// of the file it replaces: an installed agent reads it as its own user).
func (f File) Save(path string) error {
	f.Version = FileVersion
	if f.Tunnels == nil {
		f.Tunnels = []TunnelEntry{}
	}
	b, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return err
	}
	mode := fs.FileMode(0o600)
	old, serr := os.Stat(path)
	if serr == nil {
		mode = old.Mode().Perm()
	}
	tmp := path + ".new"
	_ = os.Remove(tmp)
	if err := os.WriteFile(tmp, append(b, '\n'), 0o600); err != nil {
		return err
	}
	if serr == nil {
		err = keepOwner(tmp, old)
	}
	if err == nil {
		err = os.Chmod(tmp, mode)
	}
	if err == nil {
		err = os.Rename(tmp, path)
	}
	if err != nil {
		_ = os.Remove(tmp)
	}
	return err
}
