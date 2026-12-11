package caddyfile

import (
	"strings"
	"testing"
)

func TestRedact(t *testing.T) {
	t.Parallel()
	in := strings.Join([]string{
		"{",
		"\tacme_dns cloudflare abcdefTOKEN123",
		"\tcrowdsec {",
		"\t\tapi_url http://127.0.0.1:8080",
		"\t\tapi_key SUPERSECRETKEY",
		"\t}",
		"\tsecurity {",
		"\t\toauth identity provider google {",
		"\t\t\tclient_id myid.apps",
		"\t\t\tclient_secret GOCSPX-shh",
		"\t\t}",
		"\t\tauthentication portal p {",
		"\t\t\tcrypto key sign-verify 0123456789abcdef",
		"\t\t}",
		"\t}",
		"}",
		"example.com {",
		"\ttls {",
		"\t\tdns route53 {",
		"\t\t\taccess_key_id AKIAEXAMPLE",
		"\t\t\tsecret_access_key wJalrXUtnFEMI",
		"\t\t\tregion {env.AWS_REGION}",
		"\t\t}",
		"\t}",
		"\tbasic_auth {",
		"\t\talice $2a$12$abcdefghijklmnopqrstuuMDLyiUqVRtBCqp.n1R9fv2ld2Yz6hK2",
		"\t}",
		"\treverse_proxy 127.0.0.1:8080",
		"}",
		"\tacme_dns duckdns {env.DUCK}",
	}, "\n")
	out := Redact(in)
	for _, secret := range []string{"abcdefTOKEN123", "SUPERSECRETKEY", "GOCSPX-shh", "0123456789abcdef", "AKIAEXAMPLE", "wJalrXUtnFEMI", "$2a$12$"} {
		if strings.Contains(out, secret) {
			t.Errorf("secret %q still present:\n%s", secret, out)
		}
	}
	for _, keep := range []string{"api_url http://127.0.0.1:8080", "client_id myid.apps", "reverse_proxy 127.0.0.1:8080", "region {env.AWS_REGION}", "acme_dns duckdns {env.DUCK}", "\t\talice [redacted]", "acme_dns cloudflare [redacted]", "example.com {"} {
		if !strings.Contains(out, keep) {
			t.Errorf("expected %q to survive:\n%s", keep, out)
		}
	}
	if strings.Count(out, "\n") != strings.Count(in, "\n") {
		t.Error("line count changed")
	}
}
