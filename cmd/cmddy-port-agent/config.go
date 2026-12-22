package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/Cerothen/CMDdy/internal/portagent"
)

// The config file of an agent shared by several CMDdy instances: --config, --import,
// --list and --remove.

func configPath(flagPath string) string {
	if flagPath != "" {
		return flagPath
	}
	return systemConfig()
}

// loadSource returns the tunnels to run: the config file, or the one compiled in.
func loadSource(config string) (source, error) {
	if config != "" {
		f, err := portagent.LoadFile(config)
		if errors.Is(err, os.ErrNotExist) {
			err = fmt.Errorf("%s does not exist: create it with --config %s --import tunnel.json", config, config)
		}
		return source{path: config, file: f}, err
	}
	cfg, err := portagent.DecodeConfig(embedded)
	if err != nil {
		return source{}, fmt.Errorf("%v: add one exported from CMDdy (Port Tunnel, Agents, Download Config) with --config config.json --import tunnel.json, then run --config config.json", err)
	}
	return source{file: portagent.File{Port: cfg.Port, Tunnels: []portagent.TunnelEntry{{Config: cfg}}}}, nil
}

// editConfig applies --import and --remove to the config file and prints it for --list.
func editConfig(path, imp, remove string, list bool, port int) error {
	f, err := portagent.LoadFile(path)
	created := errors.Is(err, os.ErrNotExist)
	if err != nil && (!created || imp == "") {
		return err
	}
	if imp != "" {
		t, err := portagent.LoadTunnel(imp)
		if err != nil {
			return err
		}
		if created {
			f.Port = t.Port
		}
		if port > 0 {
			f.Port = port
		}
		if f.Port < 1 || f.Port > 65535 {
			f.Port = 51820
		}
		what := "Added"
		if f.Import(t) {
			what = "Updated"
		}
		if err := f.Save(path); err != nil {
			return err
		}
		if created {
			fmt.Printf("Created %s (port %d).\n", path, f.Port)
		}
		fmt.Printf("%s tunnel %s in %s.\n", what, t.Label(), path)
		if t.Port != f.Port {
			fmt.Printf("Warning: this agent uses port %d, but that CMDdy connects to port %d. Change the port there, unless a proxy passes it on.\n", f.Port, t.Port)
		}
		fmt.Println("A running agent picks this up within a few seconds.")
		if filepath.Clean(imp) != filepath.Clean(path) {
			fmt.Printf("%s holds a private key: delete it now.\n", imp)
		}
	}
	if remove != "" {
		if err := f.Remove(remove); err != nil {
			return err
		}
		if err := f.Save(path); err != nil {
			return err
		}
		fmt.Printf("Removed tunnel %s from %s.\n", remove, path)
	}
	if list {
		fmt.Printf("%s: port %d, %d tunnel(s)\n", path, f.Port, len(f.Tunnels))
		for _, t := range f.Tunnels {
			via := "WireGuard " + t.Address
			if t.WebSocket() {
				via = "WebSocket"
			}
			hosts := "any hostname"
			if len(t.AllowHosts) > 0 {
				hosts = strings.Join(t.AllowHosts, ", ")
			}
			fmt.Printf("  %s  key %s  %s  %s\n", t.Label(), portagent.Fingerprint(t.PublicID()), via, hosts)
		}
	}
	return nil
}

// installWith installs the service, with a config file when one is given.
func installWith(config string, flagPort int, yes bool) error {
	p, set := explicitPort(flagPort)
	if !set {
		p = 0 // keep the port of an existing install
	}
	return installService(p, config, yes)
}

// installConfig puts the config file in the service's folder and reports whether the
// service uses one. Tunnels already installed are kept.
func installConfig(config string) (bool, error) {
	dst := systemConfig()
	cur, err := portagent.LoadFile(dst)
	have := err == nil
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return false, err
	}
	if config == "" {
		if embedded != "" {
			return false, nil // the compiled-in tunnel
		}
		if !have {
			return false, errors.New("this agent has no tunnel yet: run --install --import tunnel.json with a config exported from CMDdy")
		}
		return true, nil
	}
	a, err1 := filepath.Abs(config)
	b, err2 := filepath.Abs(dst)
	if err := errors.Join(err1, err2); err != nil {
		return false, err
	}
	if a == b {
		if !have {
			return false, fmt.Errorf("%s does not exist", dst)
		}
		return true, nil
	}
	f, err := portagent.LoadFile(config)
	if err != nil {
		return false, err
	}
	if have {
		for _, t := range f.Tunnels {
			cur.Import(t)
		}
		cur.Port = f.Port
		f = cur
	}
	return true, f.Save(dst)
}

// serviceArgs are the arguments the installed service starts with. keep is the --port of
// an earlier install; with a config file the port comes from there.
func serviceArgs(port, keep int, useConfig bool) []string {
	var args []string
	if useConfig {
		args = append(args, "--config", systemConfig())
	} else if port == 0 {
		port = keep
	}
	if port > 0 {
		args = append(args, "--port", strconv.Itoa(port))
	}
	return args
}

// argString joins service arguments for a unit or rc script, with a leading space.
func argString(args []string) string {
	if len(args) == 0 {
		return ""
	}
	return " " + strings.Join(args, " ")
}
