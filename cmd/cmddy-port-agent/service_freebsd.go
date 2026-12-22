package main

import (
	"fmt"
	"os"
	"os/user"
	"path/filepath"
)

const (
	bsdBin    = "/usr/local/bin/cmddy-port-agent"
	bsdScript = "/usr/local/etc/rc.d/cmddy_port_agent"
)

func systemConfig() string { return "/usr/local/etc/cmddy-port-agent/config.json" }

func installService(port int, config string, yes bool) error {
	if err := needRoot(); err != nil {
		return err
	}
	keep := existingPort(bsdScript)
	if exists(bsdScript) || exists(bsdBin) {
		if err := confirm("cmddy-port-agent is already installed. Replace it?", yes); err != nil {
			return err
		}
	}
	if _, err := user.Lookup(agentUser); err != nil {
		if err := run("pw", "useradd", agentUser, "-d", "/nonexistent", "-s", "/usr/sbin/nologin", "-c", "CMDdy port agent"); err != nil {
			return err
		}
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
	_ = run("service", "cmddy_port_agent", "onestop")
	if err := copySelf(bsdBin, agentUser); err != nil {
		return err
	}
	script := fmt.Sprintf(`#!/bin/sh
# PROVIDE: cmddy_port_agent
# REQUIRE: NETWORKING
# KEYWORD: shutdown

. /etc/rc.subr

name=cmddy_port_agent
rcvar=cmddy_port_agent_enable
load_rc_config $name
: ${cmddy_port_agent_enable:=NO}

pidfile=/var/run/${name}.pid
command=/usr/sbin/daemon
command_args="-f -r -P ${pidfile} -u %s %s%s"

run_rc_command "$1"
`, agentUser, bsdBin, argString(serviceArgs(port, keep, useConfig)))
	if err := os.WriteFile(bsdScript, []byte(script), 0o755); err != nil {
		return err
	}
	if err := run("sysrc", "cmddy_port_agent_enable=YES"); err != nil {
		return err
	}
	if err := run("service", "cmddy_port_agent", "restart"); err != nil {
		return err
	}
	fmt.Printf("Installed %s as the cmddy_port_agent service (user %s).\n", bsdBin, agentUser)
	fmt.Println("To forward ports below 1024 as this user, allow them with mac_portacl or: sysctl net.inet.ip.portrange.reservedhigh=0")
	return nil
}

func uninstallService() error {
	if err := needRoot(); err != nil {
		return err
	}
	_ = run("service", "cmddy_port_agent", "onestop")
	_ = run("sysrc", "-x", "cmddy_port_agent_enable")
	_ = os.Remove(bsdScript)
	_ = os.Remove(bsdBin)
	_ = os.RemoveAll(filepath.Dir(systemConfig()))
	if _, err := user.Lookup(agentUser); err == nil {
		_ = run("pw", "userdel", agentUser)
	}
	fmt.Println("Removed the cmddy-port-agent service, program, config and user.")
	return nil
}
