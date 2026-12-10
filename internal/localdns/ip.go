package localdns

import (
	"net"
	"net/netip"
	"os"
)

// DetectIPv4 returns this machine's LAN IPv4 address: the source address of its
// default route, else the first private address on an interface that is up.
func DetectIPv4() string {
	// A UDP "connection" only picks a route; nothing is sent.
	if c, err := net.Dial("udp4", "192.0.2.1:9"); err == nil {
		a, _ := c.LocalAddr().(*net.UDPAddr)
		_ = c.Close()
		if a != nil {
			if ip, ok := netip.AddrFromSlice(a.IP); ok {
				if ip = ip.Unmap(); ip.Is4() && !ip.IsLoopback() && !ip.IsUnspecified() {
					return ip.String()
				}
			}
		}
	}
	ifs, _ := net.Interfaces()
	for _, i := range ifs {
		if i.Flags&net.FlagUp == 0 || i.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, _ := i.Addrs()
		for _, a := range addrs {
			if n, ok := a.(*net.IPNet); ok {
				if ip, ok := netip.AddrFromSlice(n.IP); ok && ip.Unmap().Is4() && ip.IsPrivate() {
					return ip.Unmap().String()
				}
			}
		}
	}
	return ""
}

// InContainer reports whether CMDdy runs in a container, where the detected address
// is usually the container's own and not reachable from the LAN.
func InContainer() bool {
	for _, p := range []string{"/.dockerenv", "/run/.containerenv"} {
		if _, err := os.Stat(p); err == nil {
			return true
		}
	}
	return false
}
