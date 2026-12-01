# Certificates and TLS

Caddy gets and renews certificates by itself. CMDdy tells it **how**: which certificate authority, which email,
which challenge, and which hosts use which certificate. The **Certificates & TLS** page has the tabs
**Certificates**, **ACME & DNS-01**, **Wildcards**, **Storage** and **Local CA**.

![Certificates & TLS](screenshots/certificates-tls.png)

## Certificate source per host

On a host's **Certificates & TLS** tab:

| Source | Meaning | Caddyfile |
| --- | --- | --- |
| **Automatic** | A public certificate from ACME (Let's Encrypt or ZeroSSL), or the local CA if ACME isn't set up | nothing, or `tls <email>` |
| **Internal** | Caddy's own local CA. Good for LAN-only names like `nas.home.arpa` | `tls internal` |
| **Custom files** | Your own certificate and key (PEM files) | `tls cert.pem key.pem` |
| **Off** | Plain HTTP only | `http://` site address |

You can also limit TLS versions (1.2 and 1.3, or 1.3 only), turn on **Force HTTPS** (redirect HTTP to HTTPS),
and send **HSTS** for this host.

## ACME & DNS-01

- **ACME email:** needed for public certificates. Without one (or with **local certificates only**) Caddy never
  contacts a public CA and uses its local CA instead.
- **CA:** Let's Encrypt (production or staging) or ZeroSSL. Use staging while testing, because production has
  rate limits.
- **Let's Encrypt lifetime:** classic 90 days, the TLS server profile, or short-lived 6-day certificates.

### HTTP-01 / TLS-ALPN-01 (the default)

The CA connects to your server on port 80 or 443 to check you own the name. Both ports must reach Caddy from
the internet (directly, through port forwarding, or through the [SSH tunnel](settings.md#ssh-tunnel)).

### DNS-01

The CA checks a TXT record that Caddy creates through your DNS provider's API. No inbound ports are needed, and
it is the only way to get **wildcard certificates**. Supported providers (31): ACME-DNS, Alibaba Cloud DNS, Azure DNS, Bunny, Cloudflare, ClouDNS, deSEC, DigitalOcean, DNSimple, DuckDNS, dynv6, Gandi, GoDaddy, Google Cloud DNS, Hetzner, Infomaniak, IONOS, Linode, Mail-in-a-Box, Namecheap, NameSilo, netcup, Netlify, Njalla, OVHcloud, Porkbun, PowerDNS, RFC 2136 (BIND, Knot and others), AWS Route 53, Tencent Cloud DNSPod and Vultr. Each needs its `caddy-dns` plugin; a provider whose plugin is missing is shown
disabled with a **Needs caddy-dns/…** badge.

> **Warning:** Give the DNS API token the smallest rights it needs (for Cloudflare: Zone → DNS → Edit, for the
> one zone only). The token is stored in CMDdy's database and is shown as `[redacted]` in diffs and exports.

## Wildcards

A wildcard certificate (`*.example.com`) covers every direct subdomain. Add the domain on the **Wildcards** tab;
hosts that are direct subdomains share the certificate instead of getting one each (Caddy 2.10 and newer). Each wildcard shows the first
four hosts that use it; **+N more** opens the full list.

## Certificates

Every certificate in Caddy's storage, with names, issuer, key type, expiry, renewal status and the hosts that
use it. You can:

- **Export** a certificate, or its private key (admins only, recorded in the audit log);
- **Re-issue** a certificate (the old one is moved to `cert-backups/`);
- see warnings before any certificate expires.

## Local CA

Caddy's local CA signs certificates for internal names. Download its root certificate and install it on your
devices so their browsers trust those sites.

## Related

- [Caddy security practices](caddy-security-practices.md#https-everywhere) · [Troubleshooting](troubleshooting.md#certificates-are-not-issued)
