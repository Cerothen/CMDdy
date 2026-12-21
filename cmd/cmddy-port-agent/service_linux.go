package main

import (
	"fmt"
	"os"
	"os/user"
)

const (
	linuxBin  = "/usr/local/bin/cmddy-port-agent"
	linuxUnit = "/etc/systemd/system/cmddy-port-agent.service"
)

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

func installService(port int, yes bool) error {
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
`, agentUser, linuxBin, portArgs(port, keep))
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
	fmt.Printf("Installed %s as the %s service (user %s). Allow its UDP port in the firewall.\n", linuxBin, serviceName, agentUser)
	return nil
}

func uninstallService() error {
	if err := needRoot(); err != nil {
		return err
	}
	_ = run("systemctl", "disable", "--now", serviceName)
	_ = os.Remove(linuxUnit)
	_ = run("systemctl", "daemon-reload")
	_ = os.Remove(linuxBin)
	if _, err := user.Lookup(agentUser); err == nil {
		if err := run("userdel", agentUser); err != nil {
			_ = run("deluser", agentUser)
		}
	}
	fmt.Println("Removed the cmddy-port-agent service, program and user.")
	return nil
}
