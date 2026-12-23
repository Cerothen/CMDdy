package localdns

import (
	"context"
	"net/http"
)

// AdGuard Home: DNS rewrites (/control/rewrite/*), HTTP basic auth.
func init() {
	register(&Provider{Key: "adguard", Label: "AdGuard Home", URLExample: "http://192.168.1.2:3000", Wildcards: true,
		Info: "Uses DNS rewrites (Filters > DNS rewrites). Sign in with an AdGuard Home admin user.",
		Fields: []Field{
			{Key: "username", Label: "Username", Type: "text", Required: true},
			{Key: "password", Label: "Password", Type: "password", Required: true},
			skipTLSField,
		},
		newClient: func(base string, cfg map[string]string, hc *http.Client) Client {
			return &adguard{base: base, hc: hc, hdr: basicAuth(cfg["username"], cfg["password"])}
		}})
}

type adguard struct {
	base string
	hc   *http.Client
	hdr  http.Header
}

type agRewrite struct {
	Domain string `json:"domain"`
	Answer string `json:"answer"`
}

func (a *adguard) List(ctx context.Context, _ []string) ([]Record, error) {
	var list []agRewrite
	if err := call(ctx, a.hc, http.MethodGet, a.base+"/control/rewrite/list", a.hdr, nil, &list); err != nil {
		return nil, err
	}
	out := []Record{}
	for _, r := range list {
		if t := RecordType(r.Answer); t != "" {
			out = append(out, Record{Host: r.Domain, Type: t, Value: r.Answer})
		}
	}
	return out, nil
}

func (a *adguard) Add(ctx context.Context, rec Record) (string, error) {
	return "", call(ctx, a.hc, http.MethodPost, a.base+"/control/rewrite/add", a.hdr, agRewrite{rec.Host, rec.Value}, nil)
}

func (a *adguard) Delete(ctx context.Context, rec Record) error {
	return call(ctx, a.hc, http.MethodPost, a.base+"/control/rewrite/delete", a.hdr, agRewrite{rec.Host, rec.Value}, nil)
}

func (a *adguard) Apply(context.Context) error { return nil }
func (a *adguard) Close(context.Context)       {}
