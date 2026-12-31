package main

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strings"
	"time"

	"github.com/Cerothen/CMDdy/internal/portagent"
)

const (
	linuxBin  = "/usr/local/bin/cmddy-port-agent"
	linuxUnit = "/etc/systemd/system/cmddy-port-agent.service"
)

func systemConfig() string { return "/etc/cmddy-port-agent/config.json" }

func ensureUser() error {
	if _, err := user.Lookup(agentUser); err == nil {
		return nil
	}
	shell := "/usr/sbin/nologin"
	if !exists(shell) {
		shell = "/sbin/nologin"
	}
	if err := run("useradd", "--system", "--no-create-home", "--shell", shell, agentUser); err == nil {
		return nil
	}
	// BusyBox (Alpine, OpenWrt).
	if err := run("adduser", "-S", "-H", "-D", "-s", shell, agentUser); err != nil {
		return fmt.Errorf("create user %s: %w", agentUser, err)
	}
	return nil
}

func installService(port int, config string, yes bool) error {
	if err := needRoot(); err != nil {
		return err
	}
	if !exists("/run/systemd/system") {
		return fmt.Errorf("systemd is not running on this host; start %s yourself (for example from your init system) instead", linuxBin)
	}
	keep := existingPort(linuxUnit)
	if exists(linuxUnit) || exists(linuxBin) {
		if err := confirm("cmddy-port-agent is already installed. Replace it?", yes); err != nil {
			return err
		}
	}
	if err := ensureUser(); err != nil {
		return err
	}
	useConfig, err := installConfig(config)
	if err != nil {
		return err
	}
	if useConfig {
		if err := secureConfig(agentUser); err != nil {
			return err
		}
	}
	_ = run("systemctl", "stop", serviceName)
	if err := copySelf(linuxBin, agentUser); err != nil {
		return err
	}
	unit := fmt.Sprintf(`[Unit]
Description=CMDdy port tunnel agent
After=network-online.target
Wants=network-online.target

[Service]
User=%s
ExecStart=%s%s
Restart=always
RestartSec=3
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true

[Install]
WantedBy=multi-user.target
`, agentUser, linuxBin, argString(serviceArgs(port, keep, useConfig)))
	if err := os.WriteFile(linuxUnit, []byte(unit), 0o644); err != nil {
		return err
	}
	if err := run("systemctl", "daemon-reload"); err != nil {
		return err
	}
	if err := run("systemctl", "enable", serviceName); err != nil {
		return err
	}
	if err := run("systemctl", "restart", serviceName); err != nil {
		return err
	}
	fmt.Printf("Installed %s as the %s service (user %s). Allow its port in the firewall (UDP for WireGuard, TCP for WebSocket).\n", linuxBin, serviceName, agentUser)
	checkFirewall(port, keep, useConfig)
	return nil
}

// checkFirewall warns when this host's firewall blocks the port CMDdy connects to. The
// service itself can't read the rules, only the installer (root) can.
func checkFirewall(port, keep int, useConfig bool) {
	path := ""
	if useConfig {
		path = systemConfig()
	} else if port == 0 {
		port = keep
	}
	src, err := loadSource(path)
	if err != nil {
		return
	}
	if port == 0 {
		port = src.file.Port
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	out, _ := exec.CommandContext(ctx, "sh", "-c", portagent.FirewallCommand).Output()
	fw, ok := portagent.ParseFirewall(string(out))
	if !ok {
		return
	}
	seen := map[string]bool{}
	for _, t := range src.file.Tunnels {
		proto := "udp"
		if t.WebSocket() {
			proto = "tcp"
		}
		if seen[proto] {
			continue
		}
		seen[proto] = true
		for _, b := range fw.Blocks(portagent.FirewallPacket{Proto: proto, Port: port}) {
			fmt.Printf("Warning: this host's firewall blocks %s port %d (%s), so CMDdy can't connect. To allow it: %s\n",
				strings.ToUpper(proto), port, b.Rule, strings.ReplaceAll(b.Fix, "`", ""))
		}
	}
}

func uninstallService() error {
	if err := needRoot(); err != nil {
		return err
	}
	_ = run("systemctl", "disable", "--now", serviceName)
	_ = os.Remove(linuxUnit)
	_ = run("systemctl", "daemon-reload")
	_ = os.Remove(linuxBin)
	_ = os.RemoveAll(filepath.Dir(systemConfig()))
	if _, err := user.Lookup(agentUser); err == nil {
		if err := run("userdel", agentUser); err != nil {
			_ = run("deluser", agentUser)
		}
	}
	fmt.Println("Removed the cmddy-port-agent service, program, config and user.")
	return nil
}
