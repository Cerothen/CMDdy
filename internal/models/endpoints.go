package models

import (
	"fmt"
	"strconv"
	"strings"
	"time"
)

// Listener is one row of a host's listening ports table.
// Scheme is http or https for HTTP hosts, tcp, udp or tcp+udp for L4 hosts.
type Listener struct {
	Enabled bool   `json:"enabled"`
	Scheme  string `json:"scheme"`
	Port    string `json:"port"`
	Note    string `json:"note,omitempty"` // free text, one line, up to MaxEndpointNote characters
}

// MaxEndpointNote is the longest note a listener or upstream row can carry.
const MaxEndpointNote = 128

func cleanNote(s string) (string, error) {
	s = strings.Join(strings.Fields(s), " ")
	if len([]rune(s)) > MaxEndpointNote {
		return "", fmt.Errorf("notes can be at most %d characters", MaxEndpointNote)
	}
	return s, nil
}

// L4Transport returns an L4 host's transport as a listener scheme: tcp, udp or tcp+udp.
// Every listening port and upstream of an L4 host uses it.
func L4Transport(proto string) string {
	switch strings.ToLower(strings.TrimSpace(proto)) {
	case "udp":
		return "udp"
	case "both", "tcp+udp":
		return "tcp+udp"
	}
	return "tcp"
}

// Upstream is one row of a host's upstreams table.
// Scheme is http or https for reverse proxies, tcp or udp for L4 hosts.
type Upstream struct {
	Enabled bool   `json:"enabled"`
	Scheme  string `json:"scheme"`
	Host    string `json:"host"`
	Port    string `json:"port"`
	Note    string `json:"note,omitempty"`
}

// LoadBalance holds Caddy's reverse_proxy load balancing options.
type LoadBalance struct {
	Policy      string `json:"policy"`               // "" = Caddy default (random)
	PolicyArg   string `json:"policy_arg,omitempty"` // header / cookie / query name
	TryDuration string `json:"try_duration,omitempty"`
	TryInterval string `json:"try_interval,omitempty"`
	Retries     int    `json:"retries,omitempty"`
	FailDur     string `json:"fail_duration,omitempty"` // passive health: how long a failure counts
	MaxFails    int    `json:"max_fails,omitempty"`
}

// HostEndpoints is how listeners, upstreams and load balancing are stored.
type HostEndpoints struct {
	Listeners   []Listener  `json:"listeners,omitempty"`
	Upstreams   []Upstream  `json:"upstreams,omitempty"`
	LoadBalance LoadBalance `json:"load_balance"`
}

// LBPolicies lists the load balancing policies CMDdy offers, with whether they take an argument.
var LBPolicies = map[string]bool{
	"random": false, "round_robin": false, "least_conn": false, "first": false, "ip_hash": false,
	"client_ip_hash": false, "uri_hash": false, "header": true, "cookie": true, "query": true,
	"random_choose": false, "weighted_round_robin": false,
}

// PortSpec is a parsed entry of CustomPorts: "8443", "http:8080", "udp:5000".
type PortSpec struct {
	Scheme string // "" = the host's default
	Port   string
}

var portSchemes = map[string]bool{"http": true, "https": true, "tcp": true, "udp": true, "tcp+udp": true}

// ParsePortSpecs splits a CustomPorts value into ports with an optional scheme prefix.
func ParsePortSpecs(s string) []PortSpec {
	var out []PortSpec
	for _, f := range strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' || r == '\n' || r == '\t' }) {
		f = strings.TrimSpace(f)
		if f == "" {
			continue
		}
		ps := PortSpec{Port: strings.TrimPrefix(f, ":")}
		if i := strings.LastIndex(f, ":"); i > 0 && portSchemes[strings.ToLower(f[:i])] {
			ps = PortSpec{Scheme: strings.ToLower(f[:i]), Port: f[i+1:]}
		}
		out = append(out, ps)
	}
	return out
}

func validPort(p string) bool {
	n, err := strconv.Atoi(p)
	return err == nil && n >= 1 && n <= 65535
}

func validDur(s string) bool {
	if s == "" {
		return true
	}
	_, err := time.ParseDuration(s)
	return err == nil
}

// NormalizeEndpoints checks the listener and upstream tables and derives the older
// fields from them (Port80, Port443, CustomPorts, DestScheme, DestHost, DestPort),
// which the Caddyfile generator and everything else reads. httpPort and httpsPort are
// Caddy's main ports. Hosts without tables keep their fields as they are.
func (h *Host) NormalizeEndpoints(httpPort, httpsPort string) error {
	isL4 := h.Type == "l4"
	// An L4 host has one transport for all its ports and upstreams. Older clients that
	// only send per-row schemes get it from the first enabled listener.
	l4t := ""
	if isL4 {
		if strings.TrimSpace(h.L4Protocol) == "" {
			for _, l := range h.Listeners {
				if l.Enabled {
					h.L4Protocol = l.Scheme
					break
				}
			}
		}
		l4t = L4Transport(h.L4Protocol)
		h.L4Protocol = map[string]string{"tcp+udp": "both"}[l4t]
		if h.L4Protocol == "" {
			h.L4Protocol = l4t
		}
	}
	if len(h.Listeners) > 0 {
		h.Port80, h.Port443 = false, false
		var custom []string
		seen := map[string]bool{}
		for i, l := range h.Listeners {
			l.Port = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(l.Port), ":"))
			l.Scheme = strings.ToLower(strings.TrimSpace(l.Scheme))
			if isL4 {
				l.Scheme = l4t
			} else if l.Scheme != "http" {
				l.Scheme = "https"
			}
			var err error
			if l.Note, err = cleanNote(l.Note); err != nil {
				return fmt.Errorf("listening port %s: %v", l.Port, err)
			}
			h.Listeners[i] = l
			if !validPort(l.Port) {
				return fmt.Errorf("listening port %q is not a port number (1-65535)", l.Port)
			}
			if !l.Enabled {
				continue
			}
			key := l.Scheme + ":" + l.Port
			if seen[key] {
				continue
			}
			seen[key] = true
			switch {
			case !isL4 && l.Scheme == "http" && l.Port == httpPort:
				h.Port80 = true
			case !isL4 && l.Scheme == "https" && l.Port == httpsPort:
				h.Port443 = true
			case !isL4 && l.Scheme == "https":
				custom = append(custom, l.Port)
			default:
				custom = append(custom, l.Scheme+":"+l.Port)
			}
		}
		h.CustomPorts = strings.Join(custom, ", ")
	}
	if len(h.Upstreams) > 0 {
		var hosts []string
		scheme, port := "", ""
		for i, u := range h.Upstreams {
			u.Host = strings.TrimSpace(u.Host)
			u.Port = strings.TrimSpace(u.Port)
			u.Scheme = strings.ToLower(strings.TrimSpace(u.Scheme))
			if isL4 {
				// TCP+UDP hosts dial their upstreams over TCP, as before.
				u.Scheme = "tcp"
				if l4t == "udp" {
					u.Scheme = "udp"
				}
			} else if u.Scheme != "https" {
				u.Scheme = "http"
			}
			var err error
			if u.Note, err = cleanNote(u.Note); err != nil {
				return fmt.Errorf("upstream %d: %v", i+1, err)
			}
			h.Upstreams[i] = u
			if u.Host == "" && u.Port == "" {
				continue
			}
			if u.Host == "" || strings.ContainsAny(u.Host, " ,/\t") {
				return fmt.Errorf("upstream %d: enter a host name or IP address", i+1)
			}
			if u.Port != "" && !validPort(u.Port) {
				return fmt.Errorf("upstream %s: %q is not a port number", u.Host, u.Port)
			}
			if !u.Enabled {
				continue
			}
			if scheme == "" {
				scheme, port = u.Scheme, u.Port
			} else if u.Scheme != scheme && !isL4 {
				return fmt.Errorf("all enabled upstreams must use the same scheme (Caddy can't mix http and https in one proxy)")
			}
			addr := u.Host
			if strings.Contains(addr, ":") && !strings.HasPrefix(addr, "[") {
				addr = "[" + addr + "]" // IPv6
			}
			if isL4 && u.Scheme == "udp" {
				addr = "udp/" + addr
			}
			if u.Port != "" && (u.Port != port || isL4 && u.Scheme == "udp") {
				addr += ":" + u.Port
			}
			hosts = append(hosts, addr)
		}
		if scheme != "" {
			if !isL4 {
				h.DestScheme = scheme
			}
			h.DestPort = port
			// The first upstream's port is the default; others carry their own.
			if len(hosts) > 0 && strings.HasSuffix(hosts[0], ":"+port) && !strings.HasPrefix(hosts[0], "udp/") {
				hosts[0] = strings.TrimSuffix(hosts[0], ":"+port)
			}
			h.DestHost = strings.Join(hosts, ",")
		} else {
			h.DestHost, h.DestPort = "", ""
		}
	}
	lb := &h.LoadBalance
	lb.Policy = strings.TrimSpace(lb.Policy)
	if lb.Policy != "" {
		needsArg, ok := LBPolicies[lb.Policy]
		if !ok {
			return fmt.Errorf("unknown load balancing policy %q", lb.Policy)
		}
		lb.PolicyArg = strings.TrimSpace(lb.PolicyArg)
		if needsArg && (lb.PolicyArg == "" || strings.ContainsAny(lb.PolicyArg, " \t\n{}\"")) {
			return fmt.Errorf("the %s load balancing policy needs a name (one word)", lb.Policy)
		}
		if !needsArg {
			lb.PolicyArg = ""
		}
	}
	for _, d := range []string{lb.TryDuration, lb.TryInterval, lb.FailDur} {
		if !validDur(strings.TrimSpace(d)) {
			return fmt.Errorf("load balancing: %q is not a duration (e.g. 5s, 1m)", d)
		}
	}
	if lb.Retries < 0 || lb.Retries > 100 || lb.MaxFails < 0 || lb.MaxFails > 1000 {
		return fmt.Errorf("load balancing: retries and max fails must be small positive numbers")
	}
	return nil
}

// NormalizeEndpoints checks a route's upstream table and load balancing and derives
// DestScheme, DestHost and DestPort from the enabled upstreams, like a host's.
func (r *Route) NormalizeEndpoints() error {
	h := Host{Type: "reverse_proxy", Upstreams: r.Upstreams, LoadBalance: r.LoadBalance,
		DestScheme: r.DestScheme, DestHost: r.DestHost, DestPort: r.DestPort}
	if err := h.NormalizeEndpoints("80", "443"); err != nil {
		return err
	}
	r.Upstreams, r.LoadBalance = h.Upstreams, h.LoadBalance
	r.DestScheme, r.DestHost, r.DestPort = h.DestScheme, h.DestHost, h.DestPort
	return nil
}
