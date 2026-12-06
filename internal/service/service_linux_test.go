package service

import (
	"strings"
	"testing"
)

func TestSystemdUnit(t *testing.T) {
	o := Options{Exe: "/usr/bin/cmddy", DataDir: "/var/lib/cmddy", Config: "/etc/cmddy/config.yaml"}
	if err := o.check(); err != nil {
		t.Fatal(err)
	}
	u := SystemdUnit(o)
	for _, w := range []string{"ExecStart=/usr/bin/cmddy --datadir /var/lib/cmddy --config /etc/cmddy/config.yaml",
		"User=cmddy", "AmbientCapabilities=CAP_NET_BIND_SERVICE", "ProtectHome=true", "ReadWritePaths=/var/lib/cmddy"} {
		if !strings.Contains(u, w) {
			t.Errorf("unit lacks %q:\n%s", w, u)
		}
	}
	if !strings.Contains(SystemdUnit(Options{Exe: "/home/a/cmddy", DataDir: "/home/a/data"}), "ProtectHome=false") {
		t.Error("a program in a home directory needs ProtectHome off")
	}
	for _, bad := range []Options{
		{Exe: "/opt/my app/cmddy", DataDir: "/var/lib/cmddy"},
		{Exe: "/opt/cmddy", DataDir: "/var/lib/$(id)"},
		{Exe: "cmddy", DataDir: "/var/lib/cmddy"},
		{Exe: "/opt/cmddy", DataDir: "/var/lib/cmddy", User: "Root;x"},
	} {
		if bad.check() == nil {
			t.Errorf("accepted %+v", bad)
		}
	}
}

func TestOpenRCScript(t *testing.T) {
	o := Options{Exe: "/usr/bin/cmddy", DataDir: "/var/lib/cmddy", Config: "/etc/cmddy/config.yaml"}
	s := OpenRCScript(o)
	for _, w := range []string{"#!/sbin/openrc-run", `command="/usr/bin/cmddy"`, `command_args="--datadir /var/lib/cmddy --config /etc/cmddy/config.yaml"`,
		`command_user="cmddy:cmddy"`, `capabilities="^cap_net_bind_service"`, "supervisor=supervise-daemon", `export HOME="/var/lib/cmddy/home"`} {
		if !strings.Contains(s, w) {
			t.Errorf("script lacks %q:\n%s", w, s)
		}
	}
}
