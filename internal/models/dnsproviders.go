package models

import "strings"

// DNSField is one Caddyfile option of a caddy-dns provider block.
type DNSField struct {
	Key      string `json:"key"`
	Label    string `json:"label"`
	Secret   bool   `json:"secret,omitempty"`
	Optional bool   `json:"optional,omitempty"`
}

// DNSProvider is a DNS-01 provider CMDdy knows: its Caddy module name (dns.providers.<ID>),
// its Go module for the Build Center, and the options of its Caddyfile block.
type DNSProvider struct {
	ID     string     `json:"id"`
	Name   string     `json:"name"`
	Module string     `json:"module"`
	Fields []DNSField `json:"fields"`
}

func dnsTok(label string) []DNSField {
	return []DNSField{{Key: "api_token", Label: label, Secret: true}}
}

// DNSProviders is the DNS-01 provider catalogue, sorted by name. Field keys follow each
// provider's UnmarshalCaddyfile in github.com/caddy-dns/<id>.
var DNSProviders = []DNSProvider{
	{ID: "acmedns", Name: "ACME-DNS", Module: "github.com/caddy-dns/acmedns", Fields: []DNSField{
		{Key: "username", Label: "ACME-DNS username"}, {Key: "password", Label: "ACME-DNS password", Secret: true},
		{Key: "subdomain", Label: "ACME-DNS subdomain"}, {Key: "server_url", Label: "ACME-DNS server URL"}}},
	{ID: "alidns", Name: "Alibaba Cloud DNS", Module: "github.com/caddy-dns/alidns", Fields: []DNSField{
		{Key: "access_key_id", Label: "AccessKey ID"}, {Key: "access_key_secret", Label: "AccessKey secret", Secret: true},
		{Key: "region_id", Label: "Region ID (e.g. cn-hangzhou)", Optional: true}}},
	{ID: "azure", Name: "Azure DNS", Module: "github.com/caddy-dns/azure", Fields: []DNSField{
		{Key: "tenant_id", Label: "Tenant ID"}, {Key: "client_id", Label: "Client ID"},
		{Key: "client_secret", Label: "Client secret", Secret: true}, {Key: "subscription_id", Label: "Subscription ID"},
		{Key: "resource_group_name", Label: "Resource group name"}}},
	{ID: "bunny", Name: "Bunny DNS", Module: "github.com/caddy-dns/bunny", Fields: []DNSField{
		{Key: "access_key", Label: "Bunny API key", Secret: true}}},
	{ID: "cloudflare", Name: "Cloudflare", Module: "github.com/caddy-dns/cloudflare", Fields: dnsTok("Cloudflare API token")},
	{ID: "cloudns", Name: "ClouDNS", Module: "github.com/caddy-dns/cloudns", Fields: []DNSField{
		{Key: "auth_id", Label: "Auth ID", Optional: true}, {Key: "sub_auth_id", Label: "Sub auth ID", Optional: true},
		{Key: "auth_password", Label: "Auth password", Secret: true}}},
	{ID: "desec", Name: "deSEC", Module: "github.com/caddy-dns/desec", Fields: []DNSField{
		{Key: "token", Label: "deSEC token", Secret: true}}},
	{ID: "digitalocean", Name: "DigitalOcean", Module: "github.com/caddy-dns/digitalocean", Fields: dnsTok("DigitalOcean API token")},
	{ID: "dnsimple", Name: "DNSimple", Module: "github.com/caddy-dns/dnsimple", Fields: []DNSField{
		{Key: "api_access_token", Label: "API access token", Secret: true}, {Key: "account_id", Label: "Account ID", Optional: true}}},
	{ID: "duckdns", Name: "DuckDNS", Module: "github.com/caddy-dns/duckdns", Fields: dnsTok("DuckDNS token")},
	{ID: "dynv6", Name: "dynv6", Module: "github.com/caddy-dns/dynv6", Fields: []DNSField{
		{Key: "token", Label: "dynv6 HTTP token", Secret: true}}},
	{ID: "gandi", Name: "Gandi", Module: "github.com/caddy-dns/gandi", Fields: []DNSField{
		{Key: "bearer_token", Label: "Personal access token", Secret: true}}},
	{ID: "godaddy", Name: "GoDaddy", Module: "github.com/caddy-dns/godaddy", Fields: dnsTok("API key and secret (key:secret)")},
	{ID: "googleclouddns", Name: "Google Cloud DNS", Module: "github.com/caddy-dns/googleclouddns", Fields: []DNSField{
		{Key: "gcp_project", Label: "GCP project ID"},
		{Key: "gcp_application_default", Label: "Service account JSON file path (empty: default credentials)", Optional: true}}},
	{ID: "hetzner", Name: "Hetzner", Module: "github.com/caddy-dns/hetzner/v2", Fields: dnsTok("Hetzner API token")},
	{ID: "infomaniak", Name: "Infomaniak", Module: "github.com/caddy-dns/infomaniak", Fields: dnsTok("Infomaniak API token")},
	{ID: "ionos", Name: "IONOS", Module: "github.com/caddy-dns/ionos", Fields: dnsTok("IONOS API key (prefix.secret)")},
	{ID: "linode", Name: "Linode (Akamai)", Module: "github.com/caddy-dns/linode", Fields: dnsTok("Linode API token")},
	{ID: "mailinabox", Name: "Mail-in-a-Box", Module: "github.com/caddy-dns/mailinabox", Fields: []DNSField{
		{Key: "api_url", Label: "API URL (https://box.example.com/admin/dns/custom)"},
		{Key: "email_address", Label: "Admin email address"}, {Key: "password", Label: "Admin password", Secret: true}}},
	{ID: "namecheap", Name: "Namecheap", Module: "github.com/caddy-dns/namecheap", Fields: []DNSField{
		{Key: "user", Label: "Namecheap API username"}, {Key: "api_key", Label: "Namecheap API key", Secret: true}}},
	{ID: "namesilo", Name: "NameSilo", Module: "github.com/caddy-dns/namesilo", Fields: dnsTok("NameSilo API key")},
	{ID: "netcup", Name: "netcup", Module: "github.com/caddy-dns/netcup", Fields: []DNSField{
		{Key: "customer_number", Label: "Customer number"}, {Key: "api_key", Label: "API key"},
		{Key: "api_password", Label: "API password", Secret: true}}},
	{ID: "netlify", Name: "Netlify", Module: "github.com/caddy-dns/netlify", Fields: []DNSField{
		{Key: "personal_access_token", Label: "Personal access token", Secret: true}}},
	{ID: "njalla", Name: "Njalla", Module: "github.com/caddy-dns/njalla", Fields: dnsTok("Njalla API token")},
	{ID: "ovh", Name: "OVHcloud", Module: "github.com/caddy-dns/ovh", Fields: []DNSField{
		{Key: "endpoint", Label: "Endpoint (e.g. ovh-eu)"}, {Key: "application_key", Label: "Application key"},
		{Key: "application_secret", Label: "Application secret", Secret: true}, {Key: "consumer_key", Label: "Consumer key", Secret: true}}},
	{ID: "porkbun", Name: "Porkbun", Module: "github.com/caddy-dns/porkbun", Fields: []DNSField{
		{Key: "api_key", Label: "Porkbun API key"}, {Key: "api_secret_key", Label: "Porkbun secret API key", Secret: true}}},
	{ID: "powerdns", Name: "PowerDNS", Module: "github.com/caddy-dns/powerdns", Fields: []DNSField{
		{Key: "server_url", Label: "Server URL"}, {Key: "api_token", Label: "API key", Secret: true},
		{Key: "server_id", Label: "Server ID (default: localhost)", Optional: true}}},
	{ID: "rfc2136", Name: "RFC 2136 (BIND, Knot, …)", Module: "github.com/caddy-dns/rfc2136", Fields: []DNSField{
		{Key: "server", Label: "DNS server (host:port)"}, {Key: "key_name", Label: "TSIG key name"},
		{Key: "key_alg", Label: "TSIG algorithm (e.g. hmac-sha256)"}, {Key: "key", Label: "TSIG secret (base64)", Secret: true}}},
	{ID: "route53", Name: "AWS Route 53", Module: "github.com/caddy-dns/route53", Fields: []DNSField{
		{Key: "access_key_id", Label: "AWS access key ID"}, {Key: "secret_access_key", Label: "AWS secret access key", Secret: true},
		{Key: "region", Label: "AWS region (e.g. us-east-1)"}, {Key: "hosted_zone_id", Label: "Hosted zone ID", Optional: true}}},
	{ID: "tencentcloud", Name: "Tencent Cloud DNSPod", Module: "github.com/caddy-dns/tencentcloud", Fields: []DNSField{
		{Key: "secret_id", Label: "SecretId"}, {Key: "secret_key", Label: "SecretKey", Secret: true}}},
	{ID: "vultr", Name: "Vultr", Module: "github.com/caddy-dns/vultr", Fields: dnsTok("Vultr API key")},
}

// DNSProviderByID finds a provider of the catalogue.
func DNSProviderByID(id string) (DNSProvider, bool) {
	id = strings.ToLower(strings.TrimSpace(id))
	for _, p := range DNSProviders {
		if p.ID == id {
			return p, true
		}
	}
	return DNSProvider{}, false
}

// DNSProviderModule is the Go module that provides dns.providers.<id>.
func DNSProviderModule(id string) string {
	if p, ok := DNSProviderByID(id); ok {
		return p.Module
	}
	return "github.com/caddy-dns/" + strings.ToLower(strings.TrimSpace(id))
}

// DNSFieldAllowed reports whether key is an option of the provider. Unknown providers
// (a custom build) accept any well-formed key.
func DNSFieldAllowed(id, key string) bool {
	p, ok := DNSProviderByID(id)
	if !ok {
		return true
	}
	for _, f := range p.Fields {
		if f.Key == key {
			return true
		}
	}
	return false
}
