package portagent

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/netstack"
)

// Peer is the other end of a WireGuard interface.
type Peer struct {
	PublicKey string     // base64
	Address   netip.Addr // its tunnel IP (allowed IP /32 or /128)
	Endpoint  string     // "ip:port" to send to; "" = learn it from the peer's handshake
	Keepalive int        // seconds; 0 = off
}

// Tunnel is a userspace WireGuard interface with its own TCP/IP stack.
type Tunnel struct {
	Net  *netstack.Net
	Port int // UDP port WireGuard listens on (0 = picked by the OS)
	dev  *device.Device
}

// newBind returns the UDP socket WireGuard uses: plain Go sockets on every platform. The
// library's default on Windows stops receiving for good once a packet it sent is refused,
// which happens whenever the other end is not running yet or restarts.
func newBind() conn.Bind { return conn.NewStdNetBind() }

// Open starts a WireGuard interface with tunnel address addr on UDP port listenPort
// (0 = any). logf (may be nil) gets WireGuard's error messages.
func Open(privKey string, addr netip.Addr, listenPort int, peers []Peer, logf func(string, ...any)) (*Tunnel, error) {
	return open(newBind(), privKey, addr, listenPort, peers, logf)
}

// OpenTunnel starts a WireGuard interface on a UDP port it shares with others.
func (p *SharedPort) OpenTunnel(privKey string, addr netip.Addr, peers []Peer, logf func(string, ...any)) (*Tunnel, error) {
	pub, err := WGPublicKey(privKey)
	if err != nil {
		return nil, err
	}
	b, err := p.bind(pub)
	if err != nil {
		return nil, err
	}
	return open(b, privKey, addr, p.Port, peers, logf)
}

func open(bind conn.Bind, privKey string, addr netip.Addr, listenPort int, peers []Peer, logf func(string, ...any)) (*Tunnel, error) {
	key, err := hexKey(privKey)
	if err != nil {
		return nil, err
	}
	tdev, tnet, err := netstack.CreateNetTUN([]netip.Addr{addr}, nil, MTU)
	if err != nil {
		return nil, err
	}
	errf := device.DiscardLogf
	if logf != nil {
		errf = func(f string, a ...any) { logf("wireguard: "+f, a...) }
	}
	dev := device.NewDevice(tdev, bind, &device.Logger{Verbosef: device.DiscardLogf, Errorf: errf})
	var b strings.Builder
	fmt.Fprintf(&b, "private_key=%s\nlisten_port=%d\n", key, listenPort)
	for _, p := range peers {
		pc, err := peerConfig(p)
		if err != nil {
			dev.Close()
			return nil, err
		}
		b.WriteString(pc)
	}
	if err := dev.IpcSet(b.String()); err != nil {
		dev.Close()
		return nil, fmt.Errorf("configure WireGuard: %w", err)
	}
	if err := dev.Up(); err != nil {
		dev.Close()
		return nil, fmt.Errorf("start WireGuard on UDP port %d: %w", listenPort, err)
	}
	t := &Tunnel{Net: tnet, dev: dev, Port: listenPort}
	if listenPort == 0 {
		if v := t.get("listen_port"); v != "" {
			t.Port, _ = strconv.Atoi(v)
		}
	}
	return t, nil
}

func peerConfig(p Peer) (string, error) {
	k, err := hexKey(p.PublicKey)
	if err != nil {
		return "", err
	}
	bits := 32
	if p.Address.Is6() {
		bits = 128
	}
	s := fmt.Sprintf("public_key=%s\nallowed_ip=%s/%d\n", k, p.Address, bits)
	if p.Endpoint != "" {
		s += "endpoint=" + p.Endpoint + "\n"
	}
	if p.Keepalive > 0 {
		s += fmt.Sprintf("persistent_keepalive_interval=%d\n", p.Keepalive)
	}
	return s, nil
}

// SetEndpoint points an existing peer at a new address (after its host name resolved anew).
func (t *Tunnel) SetEndpoint(pub, endpoint string) error {
	k, err := hexKey(pub)
	if err != nil {
		return err
	}
	return t.dev.IpcSet(fmt.Sprintf("public_key=%s\nupdate_only=true\nendpoint=%s\n", k, endpoint))
}

// Dialer returns the Client.Dial of a CMDdy whose tunnel address is peer.
func (t *Tunnel) Dialer(peer netip.Addr) func(context.Context, Forward) (net.Conn, error) {
	return func(ctx context.Context, fw Forward) (net.Conn, error) {
		to := netip.AddrPortFrom(peer, uint16(fw.VPort))
		if fw.Proto == "udp" {
			c, err := t.Net.DialUDPAddrPort(netip.AddrPort{}, to)
			if err != nil {
				return nil, err
			}
			return c, nil
		}
		c, err := t.Net.DialContextTCPAddrPort(ctx, to)
		if err != nil {
			return nil, err
		}
		return c, nil
	}
}

// Close stops the interface and releases its UDP socket at once.
func (t *Tunnel) Close() {
	if t != nil && t.dev != nil {
		t.dev.Close()
	}
}

// get returns the first value of key in the device configuration.
func (t *Tunnel) get(key string) string {
	cfg, err := t.dev.IpcGet()
	if err != nil {
		return ""
	}
	sc := bufio.NewScanner(strings.NewReader(cfg))
	for sc.Scan() {
		if v, ok := strings.CutPrefix(sc.Text(), key+"="); ok {
			return v
		}
	}
	return ""
}

// LastHandshake returns when the peer last completed a handshake (zero = never).
func (t *Tunnel) LastHandshake(pub string) time.Time {
	k, err := hexKey(pub)
	if err != nil {
		return time.Time{}
	}
	cfg, err := t.dev.IpcGet()
	if err != nil {
		return time.Time{}
	}
	in := false
	sc := bufio.NewScanner(strings.NewReader(cfg))
	for sc.Scan() {
		line := sc.Text()
		if v, ok := strings.CutPrefix(line, "public_key="); ok {
			in = v == k
			continue
		}
		if v, ok := strings.CutPrefix(line, "last_handshake_time_sec="); ok && in {
			sec, _ := strconv.ParseInt(v, 10, 64)
			if sec == 0 {
				return time.Time{}
			}
			return time.Unix(sec, 0)
		}
	}
	return time.Time{}
}

// ResolveEndpoint looks up host and returns "ip:port" for WireGuard.
func ResolveEndpoint(host string, port int) (string, error) {
	host = strings.Trim(strings.TrimSpace(host), "[]")
	if a, err := netip.ParseAddr(host); err == nil {
		return netip.AddrPortFrom(a, uint16(port)).String(), nil
	}
	ips, err := net.LookupIP(host)
	if err != nil {
		return "", err
	}
	var pick net.IP
	for _, ip := range ips {
		if ip.To4() != nil { // prefer IPv4: more NATs and firewalls pass it
			pick = ip
			break
		}
	}
	if pick == nil && len(ips) > 0 {
		pick = ips[0]
	}
	if pick == nil {
		return "", fmt.Errorf("%s has no address", host)
	}
	a, _ := netip.AddrFromSlice(pick)
	return netip.AddrPortFrom(a.Unmap(), uint16(port)).String(), nil
}

// UDPPortFree reports whether a UDP port can be bound on every address.
func UDPPortFree(port int) bool {
	c, err := net.ListenPacket("udp", ":"+strconv.Itoa(port))
	if err != nil {
		return false
	}
	_ = c.Close()
	return true
}

// AddPeer adds a peer to a running interface.
func (t *Tunnel) AddPeer(p Peer) error {
	pc, err := peerConfig(p)
	if err != nil {
		return err
	}
	return t.dev.IpcSet(pc)
}
