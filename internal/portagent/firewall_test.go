package portagent

import (
	"net/netip"
	"os"
	"strings"
	"testing"
)

const fwHead = "@@cmddy-firewall\n@@conn 198.51.100.7 50000 10.0.0.5 22\n@@route\nIface Destination Gateway Flags RefCnt Use Metric Mask MTU Window IRTT\n" +
	"eth0 00000000 0100000A 0003 0 0 0 00000000 0 0 0\n"

// The rules of Oracle Cloud's Ubuntu images: everything but SSH is refused.
const fwOracle = fwHead + `@@iptables iptables v1.8.10 (nf_tables)
-P INPUT ACCEPT
-P FORWARD ACCEPT
-P OUTPUT ACCEPT
-A INPUT -m state --state RELATED,ESTABLISHED -j ACCEPT
-A INPUT -p icmp -j ACCEPT
-A INPUT -i lo -j ACCEPT
-A INPUT -p tcp -m state --state NEW -m tcp --dport 22 -j ACCEPT
-A INPUT -p tcp -m multiport --dports 80,8000:8010 -m comment --comment "web -j DROP" -j ACCEPT
-A INPUT -s 198.51.100.7/32 -p udp -m udp --dport 51820 -j ACCEPT
-A INPUT -p tcp -m tcp --dport 9000 -m limit --limit 5/sec -j ACCEPT
-A INPUT -j REJECT --reject-with icmp-host-prohibited
@@end
`

const fwUFW = fwHead + `@@iptables iptables v1.8.7 (nf_tables)
-P INPUT DROP
-N ufw-before-input
-N ufw-not-local
-N ufw-reject-input
-N ufw-user-input
-N ufw-user-limit
-N ufw-user-limit-accept
-A INPUT -j ufw-before-input
-A INPUT -j ufw-reject-input
-A ufw-before-input -i lo -j ACCEPT
-A ufw-before-input -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
-A ufw-before-input -m conntrack --ctstate INVALID -j DROP
-A ufw-before-input -p udp -m udp --sport 67 --dport 68 -j ACCEPT
-A ufw-before-input -j ufw-not-local
-A ufw-before-input -d 224.0.0.251/32 -p udp -m udp --dport 5353 -j ACCEPT
-A ufw-before-input -j ufw-user-input
-A ufw-not-local -m addrtype --dst-type LOCAL -j RETURN
-A ufw-not-local -m limit --limit 3/min --limit-burst 10 -j LOG
-A ufw-not-local -j DROP
-A ufw-user-input -p tcp -m tcp --dport 22 -m conntrack --ctstate NEW -m recent --set --name DEFAULT --mask 255.255.255.255 --rsource
-A ufw-user-input -p tcp -m tcp --dport 22 -m conntrack --ctstate NEW -m recent --update --seconds 30 --hitcount 6 --name DEFAULT --mask 255.255.255.255 --rsource -j ufw-user-limit
-A ufw-user-input -p tcp -m tcp --dport 22 -j ufw-user-limit-accept
-A ufw-user-input -p tcp -m tcp --dport 443 -j ACCEPT
-A ufw-user-limit -j REJECT --reject-with icmp-port-unreachable
-A ufw-user-limit-accept -j ACCEPT
@@ufw
@@end
`

func fixture(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return fwHead + "@@nft\n" + strings.TrimSpace(string(b)) + "\n\n"
}

func TestFirewallBlocks(t *testing.T) {
	client := netip.MustParseAddr("198.51.100.7")
	for _, c := range []struct {
		name, out, proto string
		port             int
		src              netip.Addr
		fix              string // "" = not blocked
	}{
		{"allowed port", fwOracle, "tcp", 22, netip.Addr{}, ""},
		{"multiport", fwOracle, "tcp", 80, netip.Addr{}, ""},
		{"multiport range", fwOracle, "tcp", 8005, netip.Addr{}, ""},
		{"refused by the last rule", fwOracle, "tcp", 443, netip.Addr{}, "sudo iptables -I INPUT -p tcp --dport 443 -j ACCEPT"},
		{"other protocol", fwOracle, "udp", 22, netip.Addr{}, "sudo iptables -I INPUT -p udp --dport 22 -j ACCEPT"},
		{"allowed for the client", fwOracle, "udp", 51820, client, ""},
		{"refused to other clients", fwOracle, "udp", 51820, netip.MustParseAddr("198.51.100.8"), "iptables -I INPUT -p udp --dport 51820"},
		{"allowed for some sources", fwOracle, "udp", 51820, netip.Addr{}, ""},
		{"rate limit can't be judged", fwOracle, "tcp", 9000, netip.Addr{}, ""},
		{"loopback", fwOracle, "udp", 51820, netip.MustParseAddr("127.0.0.1"), ""},
		{"ufw allow", fwUFW, "tcp", 443, netip.Addr{}, ""},
		{"ufw limit", fwUFW, "tcp", 22, netip.Addr{}, ""},
		{"ufw policy", fwUFW, "udp", 51820, client, "`sudo ufw allow 51820/udp`"},
		{"firewalld allow", fixture(t, "nft-firewalld.json") + "@@firewalld\n@@end", "tcp", 443, netip.Addr{}, ""},
		{"firewalld set", fixture(t, "nft-firewalld.json") + "@@firewalld\n@@end", "tcp", 8005, netip.Addr{}, ""},
		{"firewalld source", fixture(t, "nft-firewalld.json") + "@@firewalld\n@@end", "udp", 7000, client, "--add-port=7000/udp"},
		{"firewalld limit", fixture(t, "nft-firewalld.json") + "@@firewalld\n@@end", "udp", 7001, netip.Addr{}, ""},
		{"firewalld refuse", fixture(t, "nft-firewalld.json") + "@@firewalld\n@@end", "udp", 51820, client, "`sudo firewall-cmd --permanent --add-port=51820/udp && sudo firewall-cmd --reload`"},
		{"nft verdict map", fixture(t, "nft-filter.json") + "@@end", "tcp", 22, netip.Addr{}, ""},
		{"nft verdict map jump", fixture(t, "nft-filter.json") + "@@end", "tcp", 443, netip.Addr{}, ""},
		{"nft private client", fixture(t, "nft-filter.json") + "@@end", "udp", 51820, netip.MustParseAddr("10.0.0.9"), ""},
		{"nft policy", fixture(t, "nft-filter.json") + "@@end", "udp", 51820, client, "`sudo nft insert rule inet filter input udp dport 51820 accept`"},
	} {
		f, ok := ParseFirewall(c.out)
		if !ok {
			t.Fatalf("%s: output not recognised", c.name)
		}
		b := f.Blocks(FirewallPacket{Proto: c.proto, Port: c.port, Src: c.src})
		switch {
		case c.fix == "" && len(b) > 0:
			t.Errorf("%s: blocked by %+v", c.name, b)
		case c.fix != "" && (len(b) != 1 || !strings.Contains(b[0].Fix, c.fix) || b[0].Rule == ""):
			t.Errorf("%s: %+v, want the fix %s", c.name, b, c.fix)
		}
	}
}

func TestParseFirewallUnreadable(t *testing.T) {
	f, ok := ParseFirewall("@@cmddy-firewall\n@@conn \n@@noroot\n@@iptables iptables v1.8.7 (nf_tables)\n@@denied\n@@nft\n\n@@denied\n@@ufw\n@@end\n")
	if !ok || !f.NoRoot || !f.UFW || f.Readable(false) || len(f.Denied) != 2 || f.Client.IsValid() {
		t.Errorf("no root: ok %v, %+v", ok, f)
	}
	// Only the IPv6 rules are missing.
	f, _ = ParseFirewall("@@cmddy-firewall\n@@iptables iptables v1.8.7\n-P INPUT ACCEPT\n@@ip6tables ip6tables v1.8.7\n@@denied\n@@end\n")
	if !f.Readable(false) || f.Readable(true) {
		t.Errorf("IPv6 only: %+v", f)
	}
	for _, out := range []string{"", "'sh' is not recognized", "@@cmddy-firewall\n@@iptables x\n-P INPUT DROP"} {
		if _, ok := ParseFirewall(out); ok {
			t.Errorf("accepted %q", out)
		}
	}
}
