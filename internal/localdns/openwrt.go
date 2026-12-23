package localdns

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
)

// OpenWrt (GL.iNet routers included): Dnsmasq hostnames, the UCI dhcp "domain" sections,
// changed through the ubus JSON-RPC endpoint LuCI uses (/ubus, served by rpcd).
// Committing the dhcp config makes procd reload dnsmasq.
func init() {
	register(&Provider{Key: "openwrt", Label: "OpenWrt", URLExample: "https://192.168.1.1", Wildcards: true,
		Info: "Uses Dnsmasq hostnames (Network > DHCP and DNS > Hostnames) through the API LuCI uses. Works on GL.iNet routers too once LuCI is installed (Advanced Settings): use the LuCI address.",
		Fields: []Field{
			{Key: "username", Label: "Username", Type: "text", Default: "root", Info: "root, or a user whose rpcd ACL allows uci read and write on the dhcp config."},
			{Key: "password", Label: "Password", Type: "password", Required: true},
			skipTLSField,
		},
		newClient: func(base string, cfg map[string]string, hc *http.Client) Client {
			return &openwrt{base: base, hc: hc, user: cfg["username"], pass: cfg["password"]}
		}})
}

const ubusNoSession = "00000000000000000000000000000000"

// ubus status codes (libubus ubus_msg_status).
var ubusStatus = []string{"ok", "invalid command", "invalid argument", "method not found", "not found",
	"no data", "permission denied", "timeout", "not supported", "unknown error", "connection failed"}

type ubusError struct {
	Call string
	Code int
}

func (e *ubusError) Error() string {
	msg := "status " + fmt.Sprint(e.Code)
	if e.Code >= 0 && e.Code < len(ubusStatus) {
		msg = ubusStatus[e.Code]
	}
	return fmt.Sprintf("OpenWrt %s: %s", e.Call, msg)
}

type openwrt struct {
	base, user, pass string
	hc               *http.Client

	mu  sync.Mutex
	sid string
}

// rpc runs one ubus call and decodes its data into out (when not nil).
func (o *openwrt) rpc(ctx context.Context, sid, object, method string, args, out any) error {
	req := map[string]any{"jsonrpc": "2.0", "id": 1, "method": "call", "params": []any{sid, object, method, args}}
	var r struct {
		Result []json.RawMessage `json:"result"`
		Error  *struct {
			Code    int    `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	if err := call(ctx, o.hc, http.MethodPost, o.base+"/ubus", nil, req, &r); err != nil {
		if isStatus(err, http.StatusNotFound) {
			return fmt.Errorf("OpenWrt: no ubus API at %s/ubus (is LuCI installed?): %w", o.base, err)
		}
		return err
	}
	name := object + "." + method
	if r.Error != nil {
		return fmt.Errorf("OpenWrt %s: %s", name, r.Error.Message)
	}
	if len(r.Result) == 0 {
		return fmt.Errorf("OpenWrt %s: empty answer", name)
	}
	var code int
	if err := json.Unmarshal(r.Result[0], &code); err != nil {
		return fmt.Errorf("OpenWrt %s: unexpected answer", name)
	}
	if code != 0 {
		return &ubusError{Call: name, Code: code}
	}
	if out != nil && len(r.Result) > 1 {
		if err := json.Unmarshal(r.Result[1], out); err != nil {
			return fmt.Errorf("OpenWrt %s: unexpected answer: %w", name, err)
		}
	}
	return nil
}

func isUbus(err error, code int) bool {
	var ue *ubusError
	return errors.As(err, &ue) && ue.Code == code
}

func (o *openwrt) session(ctx context.Context) (string, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.sid != "" {
		return o.sid, nil
	}
	user := o.user
	if user == "" {
		user = "root"
	}
	var r struct {
		SID string `json:"ubus_rpc_session"`
	}
	err := o.rpc(ctx, ubusNoSession, "session", "login", map[string]any{"username": user, "password": o.pass}, &r)
	if isUbus(err, 6) {
		return "", fmt.Errorf("OpenWrt refused the username or password")
	}
	if err != nil {
		return "", err
	}
	if r.SID == "" {
		return "", fmt.Errorf("OpenWrt sign-in returned no session")
	}
	o.sid = r.SID
	return o.sid, nil
}

// addressID marks a record kept in dnsmasq's "address" list: hostnames can't be
// wildcards, but /example.com/IP there answers for the domain and every name under it.
const addressID = "address"

func addressEntry(rec Record) string { return "/" + rec.Host[2:] + "/" + rec.Value }

// addresses returns the first dnsmasq section and its address list.
func (o *openwrt) addresses(ctx context.Context, sid string) (string, []string, error) {
	var r struct {
		Values map[string]map[string]any `json:"values"`
	}
	err := o.rpc(ctx, sid, "uci", "get", map[string]any{"config": "dhcp", "type": "dnsmasq"}, &r)
	if err != nil && !isUbus(err, 4) && !isUbus(err, 5) {
		return "", nil, err
	}
	section, first := "", 0.0
	for n, sec := range r.Values {
		if i, _ := sec[".index"].(float64); section == "" || i < first {
			section, first = n, i
		}
	}
	list := []string{}
	switch v := r.Values[section]["address"].(type) {
	case string:
		list = strings.Fields(v)
	case []any:
		for _, x := range v {
			if s, ok := x.(string); ok {
				list = append(list, s)
			}
		}
	}
	return section, list, nil
}

// setAddress adds or removes one entry of the address list and keeps the others.
func (o *openwrt) setAddress(ctx context.Context, sid, entry string, present bool) error {
	section, list, err := o.addresses(ctx, sid)
	if err != nil {
		return err
	}
	if section == "" {
		return errors.New("OpenWrt has no dnsmasq section in its dhcp config")
	}
	keep := slices.DeleteFunc(slices.Clone(list), func(s string) bool { return s == entry })
	if present {
		keep = append(keep, entry)
	}
	switch {
	case slices.Equal(keep, list):
		return nil
	case len(keep) == 0:
		return o.rpc(ctx, sid, "uci", "delete", map[string]any{"config": "dhcp", "section": section, "option": "address"}, nil)
	}
	return o.rpc(ctx, sid, "uci", "set", map[string]any{"config": "dhcp", "section": section, "values": map[string]any{"address": keep}}, nil)
}

func (o *openwrt) List(ctx context.Context, _ []string) ([]Record, error) {
	sid, err := o.session(ctx)
	if err != nil {
		return nil, err
	}
	var r struct {
		Values map[string]map[string]any `json:"values"`
	}
	err = o.rpc(ctx, sid, "uci", "get", map[string]any{"config": "dhcp", "type": "domain"}, &r)
	if err != nil && !isUbus(err, 4) && !isUbus(err, 5) { // no domain sections yet
		return nil, err
	}
	names := make([]string, 0, len(r.Values))
	for n := range r.Values {
		names = append(names, n)
	}
	sort.Strings(names)
	out := []Record{}
	for _, n := range names {
		sec := r.Values[n]
		host, _ := sec["name"].(string)
		ip, _ := sec["ip"].(string)
		host, ip = strings.ToLower(strings.TrimSpace(host)), strings.TrimSpace(ip)
		if host == "" || RecordType(ip) == "" {
			continue
		}
		out = append(out, Record{Host: host, Type: RecordType(ip), Value: ip, ID: n})
	}
	_, addrs, err := o.addresses(ctx, sid)
	if err != nil {
		return nil, err
	}
	for _, a := range addrs { // /example.com/example.org/IP
		f := strings.Split(a, "/")
		ip := f[len(f)-1]
		if len(f) < 3 || RecordType(ip) == "" {
			continue
		}
		for _, d := range f[1 : len(f)-1] {
			out = append(out, Record{Host: "*." + strings.ToLower(d), Type: RecordType(ip), Value: ip, ID: addressID})
		}
	}
	return out, nil
}

func (o *openwrt) Add(ctx context.Context, rec Record) (string, error) {
	sid, err := o.session(ctx)
	if err != nil {
		return "", err
	}
	if isWildcard(rec.Host) {
		return addressID, o.setAddress(ctx, sid, addressEntry(rec), true)
	}
	var r struct {
		Section string `json:"section"`
	}
	if err := o.rpc(ctx, sid, "uci", "add", map[string]any{"config": "dhcp", "type": "domain",
		"values": map[string]string{"name": rec.Host, "ip": rec.Value}}, &r); err != nil {
		return "", err
	}
	if r.Section == "" {
		return "", fmt.Errorf("OpenWrt did not return a section for %s", rec.Host)
	}
	return r.Section, nil
}

func (o *openwrt) Delete(ctx context.Context, rec Record) error {
	if rec.ID == "" {
		return fmt.Errorf("no OpenWrt section for %s", rec.Host)
	}
	sid, err := o.session(ctx)
	if err != nil {
		return err
	}
	if rec.ID == addressID {
		return o.setAddress(ctx, sid, addressEntry(rec), false)
	}
	err = o.rpc(ctx, sid, "uci", "delete", map[string]any{"config": "dhcp", "section": rec.ID}, nil)
	if isUbus(err, 4) {
		return nil
	}
	return err
}

// Apply commits the dhcp config; procd then reloads dnsmasq.
func (o *openwrt) Apply(ctx context.Context) error {
	sid, err := o.session(ctx)
	if err != nil {
		return err
	}
	return o.rpc(ctx, sid, "uci", "commit", map[string]any{"config": "dhcp"}, nil)
}

// Close ends the rpcd session.
func (o *openwrt) Close(ctx context.Context) {
	o.mu.Lock()
	sid := o.sid
	o.sid = ""
	o.mu.Unlock()
	if sid == "" {
		return
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	_ = o.rpc(ctx, sid, "session", "destroy", map[string]any{}, nil)
}
