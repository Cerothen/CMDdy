package caddyfile

import (
	"regexp"
	"strings"
)

// Redacted replaces a secret in a Caddyfile shown to someone who should not see it.
const Redacted = "[redacted]"

// secretKeys are directive or option names whose value is a credential.
var secretKeys = map[string]bool{
	"api_key": true, "api_token": true, "auth_token": true, "token": true,
	"client_secret": true, "secret": true, "secret_key": true, "secret_access_key": true,
	"password": true, "passphrase": true, "private_key": true, "shared_secret": true,
	"hmac_key": true, "key_secret": true, "access_token": true, "refresh_token": true,
}

var bcryptAnyRe = regexp.MustCompile(`\$2[abxy]?\$\d{2}\$[./A-Za-z0-9]{53}`)

// isPlaceholder keeps values that only point at a secret ({env.X}, {file.X}).
func isPlaceholder(v string) bool {
	v = strings.Trim(v, "\"`")
	return strings.HasPrefix(v, "{env.") || strings.HasPrefix(v, "{$") || strings.HasPrefix(v, "{file.")
}

// Redact hides credentials in a Caddyfile: DNS provider tokens, CrowdSec and
// API keys, OAuth client secrets, token signing keys and password hashes. The
// structure and every other line stay as they are, so a diff still reads well.
func Redact(src string) string {
	lines := strings.Split(src, "\n")
	inDNS := 0 // brace depth inside an acme_dns / dns provider block
	for i, line := range lines {
		indent := line[:len(line)-len(strings.TrimLeft(line, " \t"))]
		f := strings.Fields(line)
		if len(f) == 0 || strings.HasPrefix(f[0], "#") {
			continue
		}
		if inDNS > 0 {
			switch {
			case f[0] == "}":
				inDNS--
			case f[len(f)-1] == "{":
				inDNS++
			case len(f) >= 2 && !isPlaceholder(f[1]):
				lines[i] = indent + f[0] + " " + Redacted
			}
			continue
		}
		switch {
		case (f[0] == "acme_dns" || f[0] == "dns") && len(f) >= 2:
			if f[len(f)-1] == "{" {
				inDNS = 1
				continue
			}
			if len(f) >= 3 && !isPlaceholder(f[2]) {
				lines[i] = indent + f[0] + " " + f[1] + " " + Redacted
			}
			continue
		case f[0] == "crypto" && len(f) >= 4 && f[1] == "key" && (f[2] == "sign-verify" || f[2] == "verify" || f[2] == "sign"):
			if !isPlaceholder(f[3]) {
				lines[i] = indent + strings.Join(f[:3], " ") + " " + Redacted
			}
			continue
		case secretKeys[strings.ToLower(f[0])] && len(f) >= 2 && f[1] != "{":
			if !isPlaceholder(f[1]) {
				lines[i] = indent + f[0] + " " + Redacted
			}
			continue
		}
		if bcryptAnyRe.MatchString(line) {
			lines[i] = bcryptAnyRe.ReplaceAllString(line, Redacted)
		}
	}
	return strings.Join(lines, "\n")
}
