package handlers

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/Cerothen/CMDdy/internal/caddyfile"
	"github.com/Cerothen/CMDdy/internal/models"
)

// Fields that end up in the Caddyfile are checked when they are saved, so a value can't
// close a block or add directives. The generator checks the final text again.

// singleLine rejects control characters, including newlines (for values the generator quotes).
func singleLine(name, v string) error {
	for _, c := range v {
		if unicode.IsControl(c) && c != '\t' {
			return fmt.Errorf("%s contains a line break or control character", name)
		}
	}
	if !caddyfile.Representable(v) {
		return fmt.Errorf("%s can't combine a backtick (`) with a backslash before a quote or at the end", name)
	}
	return nil
}

// singleToken is singleLine without spaces, and not a lone brace or a comment.
func singleToken(name, v string) error {
	v = strings.TrimSpace(v)
	if v == "" {
		return nil
	}
	if err := singleLine(name, v); err != nil {
		return err
	}
	if strings.ContainsAny(v, "\"`") {
		return fmt.Errorf("%s %q may not contain quotes", name, v)
	}
	if strings.IndexFunc(v, unicode.IsSpace) >= 0 {
		return fmt.Errorf("%s %q may not contain spaces", name, v)
	}
	if v == "{" || v == "}" || strings.HasPrefix(v, "#") || strings.HasPrefix(v, "<<") {
		return fmt.Errorf("%s %q is not allowed", name, v)
	}
	return nil
}

// colourValue accepts an empty colour or a CSS hex colour such as #3b82f6 (the
// leading # is optional; it is only written into a Caddyfile comment).
func colourValue(v string) error {
	v = strings.TrimPrefix(strings.TrimSpace(v), "#")
	if v == "" {
		return nil
	}
	if n := len(v); n == 3 || n == 4 || n == 6 || n == 8 {
		ok := true
		for _, c := range v {
			if !strings.ContainsRune("0123456789abcdefABCDEF", c) {
				ok = false
				break
			}
		}
		if ok {
			return nil
		}
	}
	return fmt.Errorf("colour %q is not a hex colour like #3b82f6", v)
}

func tokensOf(name, list string) error {
	for _, v := range strings.Fields(strings.ReplaceAll(list, ",", " ")) {
		if err := singleToken(name, v); err != nil {
			return err
		}
	}
	return nil
}

func headerLines(name, s string) error {
	for _, l := range strings.Split(s, "\n") {
		l = strings.TrimRight(l, "\r")
		if err := singleLine(name, l); err != nil {
			return err
		}
		if err := caddyfile.CheckSnippet(l); err != nil {
			return fmt.Errorf("%s: %v", name, err)
		}
		for _, f := range strings.Fields(l) {
			if f == "{" || f == "}" {
				return fmt.Errorf("%s may not contain a lone { or }", name)
			}
		}
	}
	return nil
}

// redirectFields checks a redirect host's or route's target and status code; an unset
// code becomes 302. Other types keep whatever was stored.
func redirectFields(typ string, to *string, code *int) error {
	if typ != models.TypeRedirect {
		return nil
	}
	*to = strings.TrimSpace(*to)
	if *to == "" {
		return fmt.Errorf("a redirect needs a target URL")
	}
	if err := singleToken("redirect target", *to); err != nil {
		return err
	}
	if *code == 0 {
		*code = 302
	}
	if !slices.Contains(models.RedirectCodes, *code) {
		return fmt.Errorf("invalid redirect status code %d (301, 302, 303, 307 or 308)", *code)
	}
	return nil
}

func validateHostText(h *models.Host) error {
	checks := []error{
		tokensOf("hostname", h.Hostnames),
		singleToken("target host", h.DestHost),
		singleToken("target port", h.DestPort),
		singleToken("strip prefix", h.StripPrefix),
		singleToken("prepend prefix", h.PrependPrefix),
		tokensOf("custom port", h.CustomPorts),
		tokensOf("auth bypass path", h.AuthBypassPaths),
		tokensOf("IP or list file", h.IPMatchValues),
		singleLine("site folder", h.RootDir),
		singleLine("certificate file", h.TLSCertFile),
		singleLine("key file", h.TLSKeyFile),
		singleLine("fail2ban file", h.Fail2BanFile),
		tokensOf("SNI", h.L4SNI),
		tokensOf("ALPN", h.L4ALPN),
		singleLine("L4 regex", h.L4RegexPattern),
		singleToken("Host header value", h.ProxyHeaders.HostValue),
		headerLines("extra request headers", h.ProxyHeaders.Custom),
		headerLines("response headers", h.ProxyHeaders.CustomDown),
		durationText("keep connections open", h.ProxyHeaders.StreamCloseDelay),
		singleLine("name", h.Name),
		colourValue(h.Color),
		redirectFields(h.Type, &h.RedirectTo, &h.RedirectCode),
	}
	for _, err := range checks {
		if err != nil {
			return err
		}
	}
	if err := caddyfile.CheckSnippet(h.CustomConfig); err != nil {
		return fmt.Errorf("custom directives: %v", err)
	}
	return nil
}

func validateRouteText(r *models.Route) error {
	if r.Type != "l4" {
		if err := r.NormalizeEndpoints(); err != nil {
			return err
		}
	}
	if !validHealthMode(r.Health.Mode, true) {
		return fmt.Errorf("unknown health check type %q", r.Health.Mode)
	}
	if r.Type == "reverse_proxy" {
		if err := validateHostHealth(&r.Health, models.HealthKindRoute); err != nil {
			return err
		}
	} else if r.Health.Mode != "" && r.Health.Mode != models.HealthOff {
		return fmt.Errorf("only reverse proxy routes have their own health check")
	}
	checks := []error{
		singleToken("health check target", r.Health.Target),
		singleLine("health check expected text", r.Health.ExpectBody),
		singleToken("health check expected status", r.Health.ExpectStatus),
		pathMatcherText(r),
		redirectFields(r.Type, &r.RedirectTo, &r.RedirectCode),
		singleToken("target host", r.DestHost),
		singleToken("target port", r.DestPort),
		singleToken("strip prefix", r.StripPrefix),
		singleToken("prepend prefix", r.PrependPrefix),
		singleLine("site folder", r.RootDir),
		tokensOf("auth bypass path", r.AuthBypassPaths),
		tokensOf("SNI", r.L4SNI),
		tokensOf("ALPN", r.L4ALPN),
		singleLine("L4 regex", r.L4RegexPattern),
		singleToken("Host header value", r.ProxyHeaders.HostValue),
		headerLines("extra request headers", r.ProxyHeaders.Custom),
		headerLines("response headers", r.ProxyHeaders.CustomDown),
		durationText("keep connections open", r.ProxyHeaders.StreamCloseDelay),
	}
	for _, err := range checks {
		if err != nil {
			return err
		}
	}
	if err := caddyfile.CheckSnippet(r.CustomConfig); err != nil {
		return fmt.Errorf("custom directives: %v", err)
	}
	if strings.Count(r.Notes, "\n") > 50 || len(r.Notes) > 4000 {
		return fmt.Errorf("notes are too long")
	}
	if r.AccessOverride || r.ThreatOverride {
		a := &r.Access
		for _, err := range []error{
			tokensOf("auth bypass path", a.AuthBypassPaths),
			tokensOf("IP or list file", a.IPMatchValues),
			singleLine("fail2ban file", a.Fail2BanFile),
			tokensOf("country code", strings.ReplaceAll(a.GeoIPCountries, ",", " ")),
		} {
			if err != nil {
				return fmt.Errorf("route access control: %v", err)
			}
		}
		switch a.IPMatchType {
		case "", "remote_ip", "remote_ip_list":
		default:
			return fmt.Errorf("route access control: unknown IP rule type %q", a.IPMatchType)
		}
		if strings.HasPrefix(strings.TrimSpace(r.PathMatcher), "@") {
			return fmt.Errorf("a route with its own access control needs a path, not a named matcher")
		}
	}
	return nil
}

// pathMatcherText checks a route's path: path patterns, or one regular expression.
func pathMatcherText(r *models.Route) error {
	if r.Type == "l4" {
		r.PathRegex = false
	}
	if !r.PathRegex {
		return tokensOf("path", r.PathMatcher)
	}
	re := strings.TrimSpace(r.PathMatcher)
	if re == "" {
		return fmt.Errorf("enter the regular expression the path must match")
	}
	if err := singleLine("path regular expression", re); err != nil {
		return err
	}
	if _, err := regexp.Compile(re); err != nil {
		return fmt.Errorf("path regular expression: %v", err)
	}
	return nil
}

// durationText accepts an empty value or a Go duration such as 30m or 2h.
func durationText(name, v string) error {
	v = strings.TrimSpace(v)
	if v == "" {
		return nil
	}
	d, err := time.ParseDuration(v)
	if err != nil || d < 0 {
		return fmt.Errorf("%s: %q is not a duration (use 30s, 10m, 2h)", name, v)
	}
	return nil
}
