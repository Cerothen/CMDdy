package main

import (
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
)

const (
	macBin   = "/usr/local/bin/cmddy-port-agent"
	macLabel = "com.cmddy.port-agent"
	macPlist = "/Library/LaunchDaemons/" + macLabel + ".plist"
	macGroup = "nobody" // the user's primary group (-2)
)

func systemConfig() string { return "/usr/local/etc/cmddy-port-agent/config.json" }

// ensureMacUser creates a hidden system user with a free id below 500.
func ensureMacUser() error {
	if _, err := user.Lookup(agentUser); err == nil {
		return nil
	}
	out, err := exec.Command("dscl", ".", "-list", "/Users", "UniqueID").Output()
	if err != nil {
		return err
	}
	used := map[int]bool{}
	for _, line := range strings.Split(string(out), "\n") {
		if f := strings.Fields(line); len(f) == 2 {
			n, _ := strconv.Atoi(f[1])
			used[n] = true
		}
	}
	uid := 0
	for n := 450; n < 500; n++ {
		if !used[n] {
			uid = n
			break
		}
	}
	if uid == 0 {
		return fmt.Errorf("no free user id for %s", agentUser)
	}
	p := "/Users/" + agentUser
	for _, kv := range [][]string{{"UserShell", "/usr/bin/false"}, {"RealName", "CMDdy port agent"}, {"UniqueID", strconv.Itoa(uid)},
		{"PrimaryGroupID", "-2"}, {"NFSHomeDirectory", "/var/empty"}, {"IsHidden", "1"}} {
		if err := run("dscl", ".", "-create", p, kv[0], kv[1]); err != nil {
			return err
		}
	}
	return nil
}

func installService(port int, config string, yes bool) error {
	if err := needRoot(); err != nil {
		return err
	}
	keep := existingPort(macPlist)
	if exists(macPlist) || exists(macBin) {
		if err := confirm("cmddy-port-agent is already installed. Replace it?", yes); err != nil {
			return err
		}
	}
	if err := ensureMacUser(); err != nil {
		return err
	}
	useConfig, err := installConfig(config)
	if err != nil {
		return err
	}
	if useConfig {
		if err := secureConfig(macGroup); err != nil {
			return err
		}
	}
	_ = run("launchctl", "bootout", "system/"+macLabel)
	if err := copySelf(macBin, macGroup); err != nil {
		return err
	}
	args := "<string>" + macBin + "</string>"
	for _, a := range serviceArgs(port, keep, useConfig) {
		args += "<string>" + a + "</string>"
	}
	plist := fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key><string>%s</string>
	<key>ProgramArguments</key><array>%s</array>
	<key>UserName</key><string>%s</string>
	<key>RunAtLoad</key><true/>
	<key>KeepAlive</key><true/>
</dict>
</plist>
`, macLabel, args, agentUser)
	if err := os.WriteFile(macPlist, []byte(plist), 0o644); err != nil {
		return err
	}
	if err := run("launchctl", "bootstrap", "system", macPlist); err != nil {
		return err
	}
	fmt.Printf("Installed %s as the %s launch daemon (user %s).\n", macBin, macLabel, agentUser)
	return nil
}

func uninstallService() error {
	if err := needRoot(); err != nil {
		return err
	}
	_ = run("launchctl", "bootout", "system/"+macLabel)
	_ = os.Remove(macPlist)
	_ = os.Remove(macBin)
	_ = os.RemoveAll(filepath.Dir(systemConfig()))
	if _, err := user.Lookup(agentUser); err == nil {
		_ = run("dscl", ".", "-delete", "/Users/"+agentUser)
	}
	fmt.Println("Removed the cmddy-port-agent launch daemon, program, config and user.")
	return nil
}
