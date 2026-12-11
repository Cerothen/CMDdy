// Package ddns finds CMDdy's public IP (IP lookup providers, including the SSH tunnel's
// server) and keeps DNS records at DNS hosts pointing at it (DDNS updaters).
package ddns

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/Cerothen/CMDdy/internal/models"
	"github.com/Cerothen/CMDdy/internal/safehttp"
)

// Tunnel is the SSH tunnel, the assumed public entry point when it is enabled.
type Tunnel interface {
	Enabled() bool
	Host() string
	RunRemote(ctx context.Context, cmd string) (string, error)
}

var cgnat = netip.MustParsePrefix("100.64.0.0/10")

// internal reports addresses that are not reachable from the internet.
func internal(a netip.Addr) bool {
	return a.IsPrivate() || a.IsLoopback() || a.IsLinkLocalUnicast() || a.IsUnspecified() || a.IsMulticast() || cgnat.Contains(a)
}

// CheckIP parses an address and checks its family and, unless allowed, that it is public.
func CheckIP(s string, family int, allowInternal bool) (netip.Addr, error) {
	a, err := netip.ParseAddr(strings.Trim(strings.TrimSpace(s), "[]"))
	if err != nil {
		return a, fmt.Errorf("%q is not an IP address", trimShow(s))
	}
	a = a.Unmap().WithZone("")
	if (family == 4) != a.Is4() {
		return a, fmt.Errorf("%s is not an IPv%d address", a, family)
	}
	if !allowInternal && internal(a) {
		return a, fmt.Errorf("%s is an internal address (turn on Allow Internal IPs to accept it)", a)
	}
	return a, nil
}

func trimShow(s string) string {
	s = strings.TrimSpace(s)
	if len(s) > 80 {
		return s[:80] + "..."
	}
	return s
}

var autoKeys = []string{"ip", "query", "address", "ipAddress", "ip_address", "origin"}

// Extract reads the IP from a lookup's answer: the whole body, a regex (first capture
// group, else the whole match) or a JSON path (dots, with numbers for array items).
// Auto tries a bare IP, then common JSON fields, then the first IP of the right family.
func Extract(body string, l models.DDNSLookup) (string, error) {
	body = strings.TrimSpace(body)
	switch l.Extract {
	case models.DDNSExtractRegex:
		re, err := regexp.Compile(l.Pattern)
		if err != nil {
			return "", fmt.Errorf("pattern: %v", err)
		}
		m := re.FindStringSubmatch(body)
		if m == nil {
			return "", errors.New("the pattern did not match the answer")
		}
		if len(m) > 1 {
			return strings.TrimSpace(m[1]), nil
		}
		return strings.TrimSpace(m[0]), nil
	case models.DDNSExtractJSON:
		var v any
		if err := json.Unmarshal([]byte(body), &v); err != nil {
			return "", errors.New("the answer is not JSON")
		}
		return jsonPath(v, l.Pattern)
	}
	if _, err := netip.ParseAddr(body); err == nil {
		return body, nil
	}
	var v any
	if json.Unmarshal([]byte(body), &v) == nil {
		for _, k := range autoKeys {
			if s, err := jsonPath(v, k); err == nil && s != "" {
				if _, err := netip.ParseAddr(s); err == nil {
					return s, nil
				}
			}
		}
	}
	for _, tok := range strings.FieldsFunc(body, func(r rune) bool {
		return !(r >= '0' && r <= '9' || r >= 'a' && r <= 'f' || r >= 'A' && r <= 'F' || r == '.' || r == ':')
	}) {
		if a, err := netip.ParseAddr(tok); err == nil && (l.Family == 4) == a.Unmap().Is4() {
			return tok, nil
		}
	}
	return "", errors.New("no IP address found in the answer")
}

func jsonPath(v any, path string) (string, error) {
	path = strings.TrimPrefix(strings.TrimSpace(path), "$.")
	if path == "" || path == "$" {
		return scalar(v)
	}
	for _, part := range strings.Split(path, ".") {
		switch x := v.(type) {
		case map[string]any:
			val, ok := x[part]
			if !ok {
				return "", fmt.Errorf("no %q in the answer", part)
			}
			v = val
		case []any:
			i, err := strconv.Atoi(part)
			if err != nil || i < 0 || i >= len(x) {
				return "", fmt.Errorf("no item %q in the answer", part)
			}
			v = x[i]
		default:
			return "", fmt.Errorf("%q is not inside an object or list", part)
		}
	}
	return scalar(v)
}

func scalar(v any) (string, error) {
	if s, ok := v.(string); ok {
		return strings.TrimSpace(s), nil
	}
	return "", errors.New("the path does not lead to a text value")
}

var errInternalTarget = errors.New("the lookup URL points at an internal address (turn on Allow Internal IPs to allow it)")

// lookupClient asks over the lookup's IP family; without Allow Internal IPs it also
// refuses to connect to internal addresses.
func lookupClient(l models.DDNSLookup) *http.Client {
	timeout := time.Duration(l.Timeout) * time.Second
	d := &net.Dialer{Timeout: timeout}
	if !l.AllowInternal {
		d.Control = func(_, address string, _ syscall.RawConn) error {
			host, _, _ := net.SplitHostPort(address)
			if a, err := netip.ParseAddr(host); err == nil && internal(a.Unmap()) {
				return errInternalTarget
			}
			return nil
		}
	}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.DialContext = func(ctx context.Context, _, addr string) (net.Conn, error) {
		return d.DialContext(ctx, "tcp"+strconv.Itoa(l.Family), addr)
	}
	return &http.Client{Timeout: timeout, Transport: tr, CheckRedirect: safehttp.CheckRedirect}
}

// Answer is what a lookup returned.
type Answer struct {
	IP     string `json:"ip"`
	Raw    string `json:"raw,omitempty"` // the answer's first 2 KB (tests)
	Source string `json:"source"`
}

const maxAnswer = 64 << 10

// Lookup runs one IP lookup.
func Lookup(ctx context.Context, l models.DDNSLookup, tun Tunnel) (Answer, error) {
	if l.Timeout < 1 {
		l.Timeout = 10
	}
	ctx, cancel := context.WithTimeout(ctx, time.Duration(l.Timeout+5)*time.Second)
	defer cancel()
	if l.Kind == models.DDNSLookupTunnel {
		return tunnelLookup(ctx, l, tun)
	}
	var body io.Reader
	if l.Method == http.MethodPost {
		body = strings.NewReader(l.Body)
	}
	method := l.Method
	if method == "" {
		method = http.MethodGet
	}
	req, err := http.NewRequestWithContext(ctx, method, l.URL, body)
	if err != nil {
		return Answer{}, err
	}
	for k, v := range l.Headers {
		req.Header.Set(k, v)
	}
	req.Header.Set("User-Agent", "CMDdy-DDNS")
	resp, err := lookupClient(l).Do(req)
	if err != nil {
		return Answer{}, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxAnswer))
	if err != nil {
		return Answer{}, err
	}
	ans := Answer{Raw: clip(string(raw)), Source: l.Name}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return ans, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return finish(ans, string(raw), l)
}

func finish(ans Answer, raw string, l models.DDNSLookup) (Answer, error) {
	s, err := Extract(raw, l)
	if err != nil {
		return ans, err
	}
	a, err := CheckIP(s, l.Family, l.AllowInternal)
	if err != nil {
		return ans, err
	}
	ans.IP = a.String()
	return ans, nil
}

func clip(s string) string {
	if len(s) > 2048 {
		return s[:2048]
	}
	return s
}

// shellQuote quotes s for a POSIX shell.
func shellQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

// The Python fetcher works on Python 2 and 3.
const pyFetch = "import sys\ntry:\n import urllib2 as u\nexcept ImportError:\n import urllib.request as u\n" +
	"d=u.urlopen(sys.argv[1],timeout=10).read()\nsys.stdout.write(d if isinstance(d,str) else d.decode())"

// TunnelCommand fetches url on the tunnel's server with the first tool it has:
// curl, wget, python3, python2 or python.
func TunnelCommand(url string, family int) string {
	f := "-" + strconv.Itoa(family)
	q, py := shellQuote(url), shellQuote(pyFetch)
	chain := fmt.Sprintf("curl -fsS %s -m 10 %s 2>/dev/null || wget -qO- %s -T 10 %s 2>/dev/null || "+
		"python3 -c %s %s 2>/dev/null || python2 -c %s %s 2>/dev/null || python -c %s %s", f, q, f, q, py, q, py, q, py, q)
	return "sh -c " + shellQuote(chain)
}

// cmdSafeURL limits the URLs put on a cmd.exe command line to characters cmd treats as
// plain text (no % ^ & | < > " ! or spaces).
var cmdSafeURL = regexp.MustCompile(`^https?://[A-Za-z0-9._~:/?=\[\]-]+$`)

// WindowsTunnelCommand fetches url with curl.exe (built into Windows 10 1803 and newer)
// on a Windows OpenSSH server, whose default shell is cmd.exe or PowerShell (both start
// cmd /c). ok is false for a URL that isn't safe on a cmd command line.
func WindowsTunnelCommand(url string, family int) (cmd string, ok bool) {
	if !cmdSafeURL.MatchString(url) {
		return "", false
	}
	return fmt.Sprintf(`cmd /c "curl.exe -fsS -%d -m 10 %s"`, family, url), true
}

// tunnelLookup fetches the lookup URL on the tunnel's server (with sh, else with cmd on a
// Windows server); when that server has none of the tools, the server's own address
// stands in.
func tunnelLookup(ctx context.Context, l models.DDNSLookup, tun Tunnel) (Answer, error) {
	if tun == nil || !tun.Enabled() {
		return Answer{}, errors.New("the SSH tunnel is not enabled")
	}
	out, err := tun.RunRemote(ctx, TunnelCommand(l.URL, l.Family))
	if err == nil && strings.TrimSpace(out) != "" {
		return finish(Answer{Raw: clip(out), Source: l.Name}, out, l)
	}
	if wc, ok := WindowsTunnelCommand(l.URL, l.Family); ok && ctx.Err() == nil {
		if wout, werr := tun.RunRemote(ctx, wc); werr == nil && strings.TrimSpace(wout) != "" {
			return finish(Answer{Raw: clip(wout), Source: l.Name}, wout, l)
		}
	}
	host := tun.Host()
	ans := Answer{Source: l.Name + " (server address)"}
	plain := models.DDNSLookup{Family: l.Family, AllowInternal: l.AllowInternal}
	if a, perr := netip.ParseAddr(host); perr == nil {
		return finish(ans, a.String(), plain)
	}
	addrs, rerr := net.DefaultResolver.LookupNetIP(ctx, "ip"+strconv.Itoa(l.Family), host)
	if rerr != nil || len(addrs) == 0 {
		if err == nil {
			err = errors.New("no output")
		}
		return ans, fmt.Errorf("fetching on the tunnel server failed (%v) and %s did not resolve", err, host)
	}
	return finish(ans, addrs[0].String(), plain)
}
