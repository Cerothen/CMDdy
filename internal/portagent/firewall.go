package portagent

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"math/bits"
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

// The firewall check reads the live iptables and nftables rules of a Linux host and
// follows a new incoming packet through them. A port counts as blocked only when the packet
// is certainly dropped: a rule that can't be judged (a rate limit, a list of addresses)
// never leads to a warning. A provider's cloud firewall can't be seen from the host.

// FirewallCommand prints the rules, as root or with sudo when it needs no password. It has
// no single quotes inside, so it can be wrapped in sh -c '...'.
const FirewallCommand = `sh -c 'export LC_ALL=C; PATH="$PATH:/usr/sbin:/sbin:/usr/bin:/bin"
[ "$(uname -s)" = Linux ] || exit 0
echo "@@cmddy-firewall"; echo "@@conn $SSH_CONNECTION"
r=""; ok=1
if [ "$(id -u)" != 0 ]; then r="sudo -n"; $r true >/dev/null 2>&1 || ok=0; fi
[ $ok = 1 ] || echo "@@noroot"
echo "@@route"; cat /proc/net/route 2>/dev/null
for t in iptables ip6tables; do
if command -v $t >/dev/null 2>&1; then
echo "@@$t $($t -V 2>/dev/null)"
{ [ $ok = 1 ] && $r $t -S 2>/dev/null; } || echo "@@denied"
fi
done
if command -v nft >/dev/null 2>&1; then
echo "@@nft"
{ [ $ok = 1 ] && $r nft -j list ruleset 2>/dev/null && echo; } || { echo; echo "@@denied"; }
fi
if grep -qs "^ENABLED=yes" /etc/ufw/ufw.conf; then echo "@@ufw"; fi
if systemctl is-active --quiet firewalld 2>/dev/null; then echo "@@firewalld"; fi
echo "@@end"'`

// Firewall is what FirewallCommand found.
type Firewall struct {
	Tools          []string   // iptables, ip6tables, nft: those installed
	Denied         []string   // the tools whose rules could not be read
	NoRoot         bool       // the login is not root and sudo needs a password
	UFW, Firewalld bool       // the firewall manager in use
	Client, Server netip.Addr // both ends of the SSH connection the check ran on
	iface          string     // interface of the default route
	tables         map[string]map[string]*ipChain
	compat         map[string]bool // iptables tools that write nftables rules
	nft            map[string]*nftChain
	sets           map[string][]any
}

// FirewallPacket is a new connection or datagram to a port of the host.
type FirewallPacket struct {
	Proto string // tcp or udp
	Port  int
	V6    bool
	Src   netip.Addr // invalid = any public address
}

// FirewallBlock is a rule that drops a packet, and the command that lets it through.
type FirewallBlock struct {
	Rule, Fix string
}

type ipChain struct {
	policy string
	rules  []string
}

type nftChain struct {
	Family string `json:"family"`
	Table  string `json:"table"`
	Name   string `json:"name"`
	Type   string `json:"type"`
	Hook   string `json:"hook"`
	Policy string `json:"policy"`
	rules  [][]map[string]any
}

// ParseFirewall reads the output of FirewallCommand; ok is false when it did not run (no
// sh, or not Linux) or was cut off.
func ParseFirewall(out string) (f *Firewall, ok bool) {
	f = &Firewall{tables: map[string]map[string]*ipChain{}, compat: map[string]bool{}, nft: map[string]*nftChain{}, sets: map[string][]any{}}
	started, section := false, ""
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "@@") {
			name, rest, _ := strings.Cut(line[2:], " ")
			switch name {
			case "cmddy-firewall":
				started = true
			case "conn":
				// "client port server port"
				if p := strings.Fields(rest); len(p) == 4 {
					f.Client, f.Server = parseAddr(p[0]), parseAddr(p[2])
				}
			case "noroot":
				f.NoRoot = true
			case "iptables", "ip6tables":
				f.Tools = append(f.Tools, name)
				f.compat[name] = strings.Contains(rest, "nf_tables")
				f.tables[name] = map[string]*ipChain{}
			case "nft":
				f.Tools = append(f.Tools, name)
			case "denied":
				f.Denied = append(f.Denied, section)
				continue
			case "ufw":
				f.UFW = true
			case "firewalld":
				f.Firewalld = true
			case "end":
				return f, started
			}
			section = name
			continue
		}
		if line == "" {
			continue
		}
		switch section {
		case "route":
			// "eth0 00000000 0101A8C0 ...": the first default route.
			if p := strings.Fields(line); f.iface == "" && len(p) > 7 && p[1] == "00000000" && p[7] == "00000000" {
				f.iface = p[0]
			}
		case "iptables", "ip6tables":
			f.addIPRule(section, line)
		case "nft":
			if f.parseNft(line) != nil && !slices.Contains(f.Denied, "nft") {
				f.Denied = append(f.Denied, "nft")
			}
		}
	}
	return f, false
}

func parseAddr(s string) netip.Addr {
	a, _ := netip.ParseAddr(s)
	return a.Unmap().WithZone("")
}

// Readable reports whether every tool's rules for the address family were read.
func (f *Firewall) Readable(v6 bool) bool {
	other := "ip6tables"
	if v6 {
		other = "iptables"
	}
	return len(f.Tools) > 0 && !slices.ContainsFunc(f.Denied, func(t string) bool { return t != other })
}

// Blocks returns what drops the packet; none means it gets through or can't be judged.
func (f *Firewall) Blocks(p FirewallPacket) []FirewallBlock {
	var out []FirewallBlock
	tool, fam := "iptables", "ip"
	if p.V6 {
		tool, fam = "ip6tables", "ip6"
	}
	if t := f.tables[tool]; t["INPUT"] != nil {
		w := ipWalk{f: f, p: p, chains: t}
		if v := w.chain("INPUT", 0); v == fwDrop && !w.maybe {
			out = append(out, FirewallBlock{Rule: tool + ": " + w.rule, Fix: f.ipFix(tool, w.dropChain, p)})
		}
	}
	keys := make([]string, 0, len(f.nft))
	for k := range f.nft {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for _, k := range keys {
		c := f.nft[k]
		if c.Type != "filter" || (c.Hook != "input" && c.Hook != "prerouting") || (c.Family != "inet" && c.Family != fam) {
			continue
		}
		// iptables wrote this chain and it was judged above.
		if c.Family == fam && c.Table == "filter" && c.Name == "INPUT" && f.compat[tool] && f.tables[tool]["INPUT"] != nil {
			continue
		}
		w := nftWalk{f: f, p: p}
		if v := w.chain(c, 0); v == fwDrop && !w.maybe {
			fix := f.firewalldFix(p)
			if !f.Firewalld || c.Table != "firewalld" {
				fix = fmt.Sprintf("`sudo nft insert rule %s %s %s %s dport %d accept` (add the same rule to `/etc/nftables.conf`, or wherever this server keeps its rules, so it survives a restart)",
					c.Family, c.Table, c.Name, p.Proto, p.Port)
			}
			out = append(out, FirewallBlock{Rule: "nftables: " + w.rule, Fix: fix})
		}
	}
	return out
}

// ipFix picks the command for the tool that manages the rules.
func (f *Firewall) ipFix(tool, chain string, p FirewallPacket) string {
	t := f.tables[tool]
	hasChain := func(prefix string) bool {
		for c := range t {
			if strings.HasPrefix(c, prefix) {
				return true
			}
		}
		return false
	}
	switch {
	case f.Firewalld && hasChain("INPUT_ZONES"):
		return f.firewalldFix(p)
	case f.UFW && hasChain("ufw") && (strings.HasPrefix(chain, "ufw") || chain == ""):
		return fmt.Sprintf("`sudo ufw allow %d/%s`", p.Port, p.Proto)
	}
	return fmt.Sprintf("`sudo %s -I INPUT -p %s --dport %d -j ACCEPT`, then save it so it survives a restart: `sudo netfilter-persistent save` (Debian, Ubuntu) or `sudo service iptables save` (RHEL)",
		tool, p.Proto, p.Port)
}

func (f *Firewall) firewalldFix(p FirewallPacket) string {
	return fmt.Sprintf("`sudo firewall-cmd --permanent --add-port=%d/%s && sudo firewall-cmd --reload`", p.Port, p.Proto)
}

// tri is the answer to "does this match the packet".
type tri int

const (
	no tri = iota
	maybe
	yes
)

func (t tri) not() tri { return yes - t }

func triOf(b bool) tri {
	if b {
		return yes
	}
	return no
}

type fwVerdict int

const (
	fwNone fwVerdict = iota // the packet goes on to the next rule
	fwAccept
	fwDrop
)

const maxChainDepth = 32

// source reports whether the packet comes from the prefix.
func (p FirewallPacket) source(n netip.Prefix) tri {
	if p.V6 != n.Addr().Is6() {
		return no
	}
	if p.Src.IsValid() {
		return triOf(n.Contains(p.Src))
	}
	a := n.Addr()
	switch {
	case n.Bits() == 0:
		return yes
	case a.IsPrivate() || a.IsLoopback() || a.IsLinkLocalUnicast() || a.IsMulticast():
		return no
	}
	return maybe
}

func (f *Firewall) dest(p FirewallPacket, n netip.Prefix) tri {
	switch {
	case p.V6 != n.Addr().Is6():
		return no
	case n.Bits() == 0:
		return yes
	case n.Addr().IsLoopback() && !p.Src.IsLoopback(), n.Addr().IsMulticast():
		return no
	case f.Server.IsValid() && f.Server.Is6() == p.V6:
		return triOf(n.Contains(f.Server))
	}
	return maybe
}

// fromInterface compares an interface name; a trailing + (iptables) or * (nftables)
// matches any ending.
func (f *Firewall) fromInterface(p FirewallPacket, name string) tri {
	have := f.iface
	switch {
	case p.Src.IsLoopback():
		have = "lo"
	case name == "lo":
		return no
	case p.Src.IsPrivate():
		have = "" // may not arrive on the default route's interface
	}
	if have == "" {
		return maybe
	}
	if n := strings.TrimRight(name, "+*"); n != name {
		return triOf(strings.HasPrefix(have, n))
	}
	return triOf(have == name)
}

func parsePrefix(s string) (netip.Prefix, bool) {
	if a, err := netip.ParseAddr(s); err == nil {
		return netip.PrefixFrom(a, a.BitLen()), true
	}
	if n, err := netip.ParsePrefix(s); err == nil {
		return n, true
	}
	// "10.0.0.0/255.0.0.0"
	if a, m, ok := strings.Cut(s, "/"); ok {
		addr, err1 := netip.ParseAddr(a)
		mask, err2 := netip.ParseAddr(m)
		if err1 == nil && err2 == nil && addr.Is4() && mask.Is4() {
			b := mask.As4()
			v := binary.BigEndian.Uint32(b[:])
			if n := bits.LeadingZeros32(^v); v<<n == 0 {
				return netip.PrefixFrom(addr, n), true
			}
		}
	}
	return netip.Prefix{}, false
}

// ---- iptables ----

func (f *Firewall) addIPRule(tool, line string) {
	p := strings.Fields(line)
	if len(p) < 2 {
		return
	}
	c := f.tables[tool][p[1]]
	if c == nil {
		c = &ipChain{}
		f.tables[tool][p[1]] = c
	}
	switch {
	case p[0] == "-P" && len(p) > 2:
		c.policy = p[2]
	case p[0] == "-A":
		c.rules = append(c.rules, line)
	}
}

// ipWalk follows a packet through iptables chains. maybe is set once a rule that can't be
// judged could have let the packet through.
type ipWalk struct {
	f         *Firewall
	p         FirewallPacket
	chains    map[string]*ipChain
	maybe     bool
	rule      string // what dropped it
	dropChain string // its chain ("" = the policy)
}

func (w *ipWalk) chain(name string, depth int) fwVerdict {
	c := w.chains[name]
	if c == nil || depth > maxChainDepth {
		return fwNone
	}
	for _, r := range c.rules {
		m, target, isGoto := w.match(splitQuoted(r)[2:])
		if m == no {
			continue
		}
		v := fwNone
		switch target {
		case "ACCEPT":
			v = fwAccept
		case "DROP", "REJECT":
			v = fwDrop
			if m == yes {
				w.rule, w.dropChain = r, name
			}
		case "NFQUEUE":
			w.maybe = true
		case "RETURN":
			if m == yes {
				return fwNone
			}
			w.maybe = true
		default:
			v = w.chain(target, depth+1)
			if isGoto && m == yes && v == fwNone {
				return w.end(name, c)
			}
		}
		if m == yes && v != fwNone {
			return v
		}
		if v == fwAccept || (isGoto && m == maybe) {
			w.maybe = true
		}
	}
	return w.end(name, c)
}

// end is the verdict at the end of a chain: its policy, for a built-in chain.
func (w *ipWalk) end(name string, c *ipChain) fwVerdict {
	if c.policy != "DROP" {
		return fwNone
	}
	w.rule, w.dropChain = "-P "+name+" DROP", ""
	return fwDrop
}

// splitQuoted splits a rule at spaces, keeping "quoted text" together.
func splitQuoted(s string) []string {
	var out []string
	var b strings.Builder
	in, quoted := false, false
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case c == '\\' && in && i+1 < len(s):
			i++
			b.WriteByte(s[i])
		case c == '"':
			in, quoted = !in, true
		case c == ' ' && !in:
			if b.Len() > 0 || quoted {
				out = append(out, b.String())
			}
			b.Reset()
			quoted = false
		default:
			b.WriteByte(c)
		}
	}
	if b.Len() > 0 || quoted {
		out = append(out, b.String())
	}
	return out
}

// match judges the options of one "iptables -S" rule and returns its target.
func (w *ipWalk) match(args []string) (m tri, target string, isGoto bool) {
	m = yes
	neg := false
	for i := 0; i < len(args); i++ {
		opt := args[i]
		if opt == "!" {
			neg = true
			continue
		}
		val := ""
		if i+1 < len(args) {
			val = args[i+1]
		}
		r := yes
		switch opt {
		case "-j", "-g":
			return m, val, opt == "-g"
		case "-m":
			i++
			switch val {
			case "tcp", "udp", "multiport", "conntrack", "state", "addrtype", "comment":
			default:
				r = maybe // its options may follow; some modules have none
			}
		case "-p":
			i++
			r = triOf(val == "all" || val == "0" || val == w.p.Proto)
		case "-s", "-d":
			i++
			n, ok := parsePrefix(val)
			switch {
			case !ok:
				r = maybe
			case opt == "-s":
				r = w.p.source(n)
			default:
				r = w.f.dest(w.p, n)
			}
		case "-i":
			i++
			r = w.f.fromInterface(w.p, val)
		case "-f":
			r = no
		case "--dport", "--dports", "--ports":
			i++
			r = no
			for _, x := range strings.Split(val, ",") {
				lo, hi, isRange := strings.Cut(x, ":")
				if !isRange {
					hi = lo
				}
				a, err1 := strconv.Atoi(lo)
				b, err2 := strconv.Atoi(hi)
				if err1 != nil || err2 != nil || (opt == "--ports" && r == no) {
					r = maybe
				}
				if err1 == nil && err2 == nil && a <= w.p.Port && w.p.Port <= b {
					r = yes
				}
			}
		case "--ctstate", "--state":
			i++
			r = triOf(slices.Contains(strings.Split(val, ","), "NEW"))
		case "--dst-type":
			i++
			r = triOf(slices.Contains(strings.Split(val, ","), "LOCAL"))
		case "--comment":
			i++
			neg = false
			continue
		case "--tcp-flags":
			comp := ""
			if i+2 < len(args) {
				comp = args[i+2]
			}
			i += 2
			want := "NONE"
			if val == "ALL" || slices.Contains(strings.Split(val, ","), "SYN") {
				want = "SYN"
			}
			r = triOf(comp == want) // a new connection's packet has only SYN set
		default:
			r = maybe
			for i+1 < len(args) && !strings.HasPrefix(args[i+1], "-") && args[i+1] != "!" {
				i++
			}
		}
		if neg {
			r, neg = r.not(), false
		}
		m = min(m, r)
	}
	return m, "", false
}

// ---- nftables ----

func (f *Firewall) parseNft(line string) error {
	var doc struct {
		Nftables []struct {
			Chain *nftChain `json:"chain"`
			Rule  *struct {
				Family string           `json:"family"`
				Table  string           `json:"table"`
				Chain  string           `json:"chain"`
				Expr   []map[string]any `json:"expr"`
			} `json:"rule"`
			Set *struct {
				Family string `json:"family"`
				Table  string `json:"table"`
				Name   string `json:"name"`
				Elem   []any  `json:"elem"`
			} `json:"set"`
		} `json:"nftables"`
	}
	if err := json.Unmarshal([]byte(line), &doc); err != nil {
		return err
	}
	for _, x := range doc.Nftables {
		switch {
		case x.Chain != nil:
			f.nft[nftKey(x.Chain.Family, x.Chain.Table, x.Chain.Name)] = x.Chain
		case x.Set != nil:
			f.sets[nftKey(x.Set.Family, x.Set.Table, x.Set.Name)] = x.Set.Elem
		}
	}
	for _, x := range doc.Nftables {
		if x.Rule == nil {
			continue
		}
		if c := f.nft[nftKey(x.Rule.Family, x.Rule.Table, x.Rule.Chain)]; c != nil {
			c.rules = append(c.rules, x.Rule.Expr)
		}
	}
	return nil
}

func nftKey(family, table, name string) string { return family + " " + table + " " + name }

// nftWalk follows a packet through nftables chains, like ipWalk.
type nftWalk struct {
	f     *Firewall
	p     FirewallPacket
	maybe bool
	rule  string
}

func (w *nftWalk) chain(c *nftChain, depth int) fwVerdict {
	if c == nil || depth > maxChainDepth {
		return fwNone
	}
	for _, expr := range c.rules {
		v, done := w.eval(c, expr, depth)
		if v != fwNone {
			return v
		}
		if done {
			break
		}
	}
	if c.Policy == "drop" {
		w.rule = fmt.Sprintf("policy drop of chain %s", nftKey(c.Family, c.Table, c.Name))
		return fwDrop
	}
	return fwNone
}

// eval runs one rule; done means the packet leaves the chain without a verdict.
func (w *nftWalk) eval(c *nftChain, expr []map[string]any, depth int) (v fwVerdict, done bool) {
	m := yes
	for _, stmt := range expr {
		for kind, body := range stmt {
			switch kind {
			case "counter", "log", "mangle", "comment", "notrack":
			case "match":
				b, _ := body.(map[string]any)
				m = min(m, w.match(c, b))
			case "vmap":
				b, _ := body.(map[string]any)
				r, verdict := w.vmap(c, b)
				if r == no {
					return fwNone, false
				}
				m = min(m, r)
				if verdict == nil {
					w.maybe = true
					return fwNone, false
				}
				return w.verdict(c, verdict, m, depth)
			case "accept", "drop", "reject", "return", "jump", "goto":
				return w.verdict(c, stmt, m, depth)
			case "queue":
				w.maybe = true
			default:
				m = min(m, maybe) // limit, xt and others
			}
			if m == no {
				return fwNone, false
			}
		}
	}
	return fwNone, false
}

func (w *nftWalk) verdict(c *nftChain, stmt map[string]any, m tri, depth int) (fwVerdict, bool) {
	v, leaves := fwNone, false
	for kind, body := range stmt {
		switch kind {
		case "accept":
			v = fwAccept
		case "drop", "reject":
			v = fwDrop
			if m == yes {
				w.rule = fmt.Sprintf("a %s rule in chain %s", kind, nftKey(c.Family, c.Table, c.Name))
			}
		case "return":
			leaves = true
		case "jump", "goto":
			b, _ := body.(map[string]any)
			target, _ := b["target"].(string)
			v = w.chain(w.f.nft[nftKey(c.Family, c.Table, target)], depth+1)
			leaves = kind == "goto"
		}
	}
	if m == yes {
		return v, leaves && v == fwNone
	}
	if v == fwAccept || leaves {
		w.maybe = true
	}
	return fwNone, false
}

func (w *nftWalk) match(c *nftChain, b map[string]any) tri {
	val, known := w.left(b["left"])
	if !known {
		return maybe
	}
	if val == nil {
		return no // a field this packet does not have
	}
	op, _ := b["op"].(string)
	switch op {
	case "==", "in":
		return w.contains(c, b["right"], val)
	case "!=":
		return w.contains(c, b["right"], val).not()
	case "<", ">", "<=", ">=":
		a, ok1 := val.(float64)
		n, ok2 := b["right"].(float64)
		if ok1 && ok2 {
			return triOf(op == "<" && a < n || op == ">" && a > n || op == "<=" && a <= n || op == ">=" && a >= n)
		}
	}
	return maybe
}

type (
	nftSource    struct{}
	nftDest      struct{}
	nftInterface struct{}
)

// left is the packet's value for the left side of a match: a string, a number or one of
// the types above. nil means the packet has no such field.
func (w *nftWalk) left(l any) (val any, known bool) {
	b, _ := l.(map[string]any)
	str := func(m map[string]any, k string) string { s, _ := m[k].(string); return s }
	if x, ok := b["payload"].(map[string]any); ok {
		proto, field := str(x, "protocol"), str(x, "field")
		switch proto {
		case "ip", "ip6":
			if (proto == "ip6") != w.p.V6 {
				return nil, true
			}
			switch field {
			case "protocol", "nexthdr":
				return w.p.Proto, true
			case "saddr":
				return nftSource{}, true
			case "daddr":
				return nftDest{}, true
			}
		case "tcp", "udp", "th":
			if proto != "th" && proto != w.p.Proto {
				return nil, true
			}
			switch field {
			case "dport":
				return float64(w.p.Port), true
			case "flags":
				return "syn", true
			}
		case "icmp", "icmpv6", "igmp", "sctp", "dccp", "esp", "ah", "arp":
			return nil, true
		}
		return nil, false
	}
	if x, ok := b["meta"].(map[string]any); ok {
		switch str(x, "key") {
		case "l4proto":
			return w.p.Proto, true
		case "nfproto":
			if w.p.V6 {
				return "ipv6", true
			}
			return "ipv4", true
		case "protocol":
			if w.p.V6 {
				return "ip6", true
			}
			return "ip", true
		case "iifname", "iif":
			return nftInterface{}, true
		}
		return nil, false
	}
	if x, ok := b["ct"].(map[string]any); ok {
		switch str(x, "key") {
		case "state":
			return "new", true
		case "status":
			return nil, true // not translated, not answered yet
		}
		return nil, false
	}
	if x, ok := b["fib"].(map[string]any); ok && str(x, "result") == "type" {
		fl, _ := json.Marshal(x["flags"])
		if strings.Contains(string(fl), "daddr") {
			return "local", true
		}
	}
	return nil, false
}

// contains reports whether the right side of a match covers val.
func (w *nftWalk) contains(c *nftChain, right, val any) tri {
	any1 := func(list []any) tri {
		r := no
		for _, x := range list {
			r = max(r, w.contains(c, x, val))
		}
		return r
	}
	switch x := right.(type) {
	case []any:
		return any1(x)
	case float64:
		n, ok := val.(float64)
		return triOf(ok && n == x)
	case string:
		if name, ok := strings.CutPrefix(x, "@"); ok {
			elem, found := w.f.sets[nftKey(c.Family, c.Table, name)]
			if !found {
				return maybe
			}
			return any1(elem)
		}
		switch v := val.(type) {
		case string:
			return triOf(v == x)
		case nftInterface:
			return w.f.fromInterface(w.p, x)
		case nftSource, nftDest:
			n, ok := parsePrefix(x)
			if !ok {
				return maybe
			}
			if _, src := v.(nftSource); src {
				return w.p.source(n)
			}
			return w.f.dest(w.p, n)
		}
		return maybe
	case map[string]any:
		if s, ok := x["set"]; ok {
			if list, ok := s.([]any); ok {
				return any1(list)
			}
			return w.contains(c, s, val)
		}
		if e, ok := x["elem"].(map[string]any); ok {
			return w.contains(c, e["val"], val)
		}
		if p, ok := x["prefix"].(map[string]any); ok {
			return w.contains(c, fmt.Sprintf("%v/%v", p["addr"], p["len"]), val)
		}
		if r, ok := x["range"].([]any); ok && len(r) == 2 {
			lo, ok1 := r[0].(float64)
			hi, ok2 := r[1].(float64)
			if n, ok := val.(float64); ok && ok1 && ok2 {
				return triOf(lo <= n && n <= hi)
			}
		}
	}
	return maybe
}

// vmap looks the packet up in a verdict map; a nil verdict with a match can't be judged.
func (w *nftWalk) vmap(c *nftChain, b map[string]any) (tri, map[string]any) {
	val, known := w.left(b["key"])
	if known && val == nil {
		return no, nil
	}
	data, _ := b["data"].(map[string]any)
	list, ok := data["set"].([]any)
	if !known || !ok {
		return maybe, nil
	}
	unsure := false
	for _, x := range list {
		pair, _ := x.([]any)
		if len(pair) != 2 {
			return maybe, nil
		}
		switch w.contains(c, pair[0], val) {
		case yes:
			if v, ok := pair[1].(map[string]any); ok {
				return yes, v
			}
			return maybe, nil
		case maybe:
			unsure = true
		}
	}
	if unsure {
		return maybe, nil
	}
	return no, nil
}
