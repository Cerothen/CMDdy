package tunnel

import (
	"reflect"
	"testing"

	"github.com/Cerothen/CMDdy/internal/models"
)

func TestRemoteOSArch(t *testing.T) {
	cases := map[[2]string]string{
		{"Linux x86_64\n", ""}: "linux-amd64",
		{"Linux aarch64", ""}:  "linux-arm64",
		{"Linux armv7l", ""}:   "linux-arm",
		{"Linux mips", "1"}:    "linux-mipsle",
		{"Linux mips", "2"}:    "linux-mips",
		{"FreeBSD amd64", ""}:  "freebsd-amd64",
		{"Darwin arm64", ""}:   "darwin-arm64",
		{"Linux riscv64", ""}:  "linux-riscv64",
		{"Linux i686", ""}:     "linux-386",
	}
	for in, want := range cases {
		if got, err := RemoteOSArch(in[0], in[1]); err != nil || got != want {
			t.Errorf("RemoteOSArch(%q) = %q %v, want %q", in[0], got, err, want)
		}
	}
	for _, bad := range []string{"", "MINGW64_NT-10.0 x86_64", "Linux s390x"} {
		if _, err := RemoteOSArch(bad, ""); err == nil {
			t.Errorf("RemoteOSArch(%q) accepted", bad)
		}
	}
}

func TestUniquePortsAndTCPForwards(t *testing.T) {
	if got := uniquePorts(22, 51820, 22, 0); !reflect.DeepEqual(got, []int{22, 51820}) {
		t.Errorf("uniquePorts = %v", got)
	}
	fs := []models.TunnelForward{{Protocol: "tcp", RemotePort: 443}, {Protocol: "udp", RemotePort: 443}}
	if got := tcpForwards(fs); len(got) != 1 || got[0].Protocol != "tcp" {
		t.Errorf("tcpForwards = %+v", got)
	}
}

func TestForwardSpecDestination(t *testing.T) {
	f := models.TunnelForward{RemoteBind: "0.0.0.0", RemotePort: 8080, LocalPort: 80, DestHost: "192.168.1.5"}
	if got := forwardSpec(f); got != "0.0.0.0:8080:192.168.1.5:80" {
		t.Errorf("forwardSpec = %q", got)
	}
	f.DestHost = ""
	if got := forwardSpec(f); got != "0.0.0.0:8080:127.0.0.1:80" {
		t.Errorf("forwardSpec = %q", got)
	}
}
