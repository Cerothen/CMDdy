package caddyfile

import (
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/Cerothen/CMDdy/internal/models"
)

// Client certificates. When the feature is on, hosts that require a client certificate
// get a client_auth block in their tls directive: Caddy trusts only the CMDdy CA, and the
// caddy-revocation-validator plugin re-reads CMDdy's revocation list (ca.crl) every
// minute, so revoking a certificate needs no reload. Hosts that allow only some users,
// groups or certificates also refuse other certificates with 403. When the feature is
// off nothing of this reaches the Caddyfile.

// Client CA files, in ClientCADir.
const (
	ClientCAFile  = "ca.pem"
	ClientCRLFile = "ca.crl"
	clientCRLWork = "crl-work"
)

// ClientCADir holds the CA certificate and revocation list that Caddy reads.
func (g *Generator) ClientCADir() string { return filepath.Join(g.dataDir, "client-ca") }

// ClientCRLWorkDir is the revocation plugin's working folder.
func (g *Generator) ClientCRLWorkDir() string { return filepath.Join(g.ClientCADir(), clientCRLWork) }

// clientAuthOf returns the host's client certificate requirement, or nil when the
// feature is off or the host doesn't require one.
func (g *Generator) clientAuthOf(host *models.Host) *models.HostClientAuth {
	if host.Type == "l4" {
		return nil
	}
	if s, err := g.db.GetClientCertSettings(); err != nil || !s.Enabled {
		return nil
	}
	all, err := g.db.ListHostClientAuth()
	if err != nil {
		// Can't tell: refuse rather than serve the host without its requirement.
		return &models.HostClientAuth{Mode: models.ClientAuthPicked}
	}
	a := all[host.ID]
	if a == nil || (a.Mode != models.ClientAuthAny && a.Mode != models.ClientAuthPicked) {
		return nil
	}
	return a
}

// clientAuthReady reports whether Caddy can check client certificates: the plugin is in
// the build and the CA files exist.
func (g *Generator) clientAuthReady() bool {
	if !g.feat().ClientRevocation {
		return false
	}
	for _, f := range []string{ClientCAFile, ClientCRLFile} {
		if _, err := os.Stat(filepath.Join(g.ClientCADir(), f)); err != nil {
			return false
		}
	}
	st, err := os.Stat(g.ClientCRLWorkDir())
	return err == nil && st.IsDir()
}

// clientAuthTLSLines is the client_auth block for the host's tls directive (nil when none).
// Every host gets the same block, so Caddy shares one revocation checker between them.
func (g *Generator) clientAuthTLSLines(host *models.Host) []string {
	if g.clientAuthOf(host) == nil || !g.clientAuthReady() || len(siteNames(host)) == 0 {
		return nil
	}
	p := func(name string) string { return quoteIfNeeded(filepath.ToSlash(filepath.Join(g.ClientCADir(), name))) }
	return []string{
		"client_auth {",
		"\tmode require_and_verify",
		"\ttrust_pool file " + p(ClientCAFile),
		"\tverifier revocation {",
		"\t\tmode crl_only",
		"\t\tcrl_config {",
		"\t\t\twork_dir " + quoteIfNeeded(filepath.ToSlash(g.ClientCRLWorkDir())),
		"\t\t\tstorage_type memory",
		"\t\t\tupdate_interval 1m",
		"\t\t\tsignature_validation_mode verify",
		"\t\t\tcrl_file " + p(ClientCRLFile),
		"\t\t\ttrusted_signature_cert_file " + p(ClientCAFile),
		"\t\t}",
		"\t}",
		"}",
	}
}

// writeClientCert refuses requests without a verified client certificate (plain HTTP,
// a host without hostnames) and, for hosts that allow only some clients, everyone else.
func (g *Generator) writeClientCert(buf *strings.Builder, host *models.Host, indent string) {
	a := g.clientAuthOf(host)
	if a == nil {
		return
	}
	if !g.clientAuthReady() {
		if !g.feat().ClientRevocation {
			g.noteMissing("client_revocation", hostLabel(host))
		}
		buf.WriteString(indent + "# WARNING: client certificates can't be checked (revocation plugin or CA files missing): every request is refused\n")
		buf.WriteString(indent + "respond \"Forbidden\" 403\n")
		return
	}
	buf.WriteString(indent + "# Client certificate from the CMDdy CA required\n")
	buf.WriteString(indent + "@cmddy_no_client_cert vars {http.request.tls.client.subject} \"\"\n")
	buf.WriteString(indent + "log_append @cmddy_no_client_cert <cmddy_block client_cert\n")
	buf.WriteString(indent + "respond @cmddy_no_client_cert \"Forbidden\" 403\n")
	if a.Mode != models.ClientAuthPicked {
		return
	}
	uris, serials := g.clientAllowList(a)
	if len(uris) == 0 && len(serials) == 0 {
		buf.WriteString(indent + "# No client is allowed (the allowed users, groups and certificates are empty)\n")
		buf.WriteString(indent + "respond \"Forbidden\" 403\n")
		return
	}
	buf.WriteString(indent + "@cmddy_client_not_allowed {\n")
	if len(uris) > 0 {
		buf.WriteString(indent + "\tnot vars {http.request.tls.client.san.uris.0} " + strings.Join(uris, " ") + "\n")
	}
	if len(serials) > 0 {
		buf.WriteString(indent + "\tnot vars {http.request.tls.client.serial} " + strings.Join(serials, " ") + "\n")
	}
	buf.WriteString(indent + "}\n")
	buf.WriteString(indent + "log_append @cmddy_client_not_allowed <cmddy_block client_cert\n")
	buf.WriteString(indent + "respond @cmddy_client_not_allowed \"Forbidden\" 403\n")
}

// clientAllowList expands a host's allowed users and groups to user URIs, and its
// allowed certificates to serial numbers.
func (g *Generator) clientAllowList(a *models.HostClientAuth) (uris, serials []string) {
	users := map[int64]bool{}
	for _, u := range a.Users {
		users[u] = true
	}
	if len(a.Groups) > 0 {
		want := map[int64]bool{}
		for _, id := range a.Groups {
			want[id] = true
		}
		if groups, err := g.db.ListGroups(); err == nil {
			for _, grp := range groups {
				if want[grp.ID] {
					for _, m := range grp.Members {
						users[m] = true
					}
				}
			}
		}
	}
	ids := make([]int64, 0, len(users))
	for u := range users {
		ids = append(ids, u)
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	for _, u := range ids {
		uris = append(uris, models.ClientUserURI(u))
	}
	if len(a.Certs) > 0 {
		want := map[int64]bool{}
		for _, id := range a.Certs {
			want[id] = true
		}
		if certs, err := g.db.ListClientCerts(); err == nil {
			for _, c := range certs {
				if want[c.ID] {
					if isDecimal(c.Serial) {
						serials = append(serials, c.Serial)
					}
				}
			}
		}
		sort.Strings(serials)
	}
	return uris, serials
}

func isDecimal(s string) bool {
	if s == "" {
		return false
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}
