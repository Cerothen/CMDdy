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
| **Custom certificate** | A certificate imported on the **Certificates** tab, picked from a list | `tls cert.pem key.pem` |
| **Off** | Plain HTTP only | `http://` site address |

You can also limit TLS versions (1.2 and 1.3, or 1.3 only), turn on **Force HTTPS** (redirect HTTP to HTTPS),
and send **HSTS** for this host.

## ACME & DNS-01

- **ACME email:** needed for public certificates. Without one (or with **local certificates only**) Caddy never
  contacts a public CA and uses its local CA instead.
- **CA:** Let's Encrypt (production or staging) or ZeroSSL. Use staging while testing, because production has
  rate limits.
- **Let's Encrypt lifetime:** classic 90 days, the TLS server profile, or short-lived 6-day certificates.
- **Renewal window:** renew when this share of a certificate's lifetime is left (Caddy's
  `renewal_window_ratio`, default a third). It applies to every certificate Caddy manages.
- **Default DNS-01 provider:** one of the providers below, used for every automatic certificate, or **None** (what a
  new installation starts with). With a default, Caddy uses only DNS-01, so names on another DNS host can't get a
  certificate. Choose **None** in that case: wildcards keep their own provider and other names use HTTP-01 / TLS-ALPN-01.
  DNS-01 providers on a supported DNS host can also be reused by [Dynamic DNS](ddns.md) updaters.
- **DNS resolvers:** name servers Caddy uses for TLS lookups, such as checking that a DNS-01 challenge record has
  propagated (Caddy's `tls_resolvers`, Caddy 2.11.2 or newer). IP addresses separated by spaces, each with an optional
  `:port` (53 by default). Blank uses the operating system's resolvers. Set them when the local DNS server answers
  differently from the public internet (split DNS) and challenges time out.
- **TLS versions:** the versions every host set to **Inherit global** allows (Caddy's default is TLS 1.2 and 1.3).
  A host can pick its own in its Certificates & TLS tab.
- **On-demand TLS:** Caddy obtains a host's certificate during the first TLS handshake instead of at startup.
  Hosts choose **Inherit**, **Enabled** or **Disabled**. Before each new certificate Caddy asks CMDdy (a loopback
  endpoint), which approves only names of hosts that use on-demand TLS. The optional **rate limit** (interval in
  seconds and burst) caps how many new names are approved per interval across all hosts; Caddy itself no longer
  supports `interval`/`burst`, so CMDdy enforces it. The **Public certificates on/off** badge in the card's corner
  shows whether Caddy may contact a public CA.

### HTTP-01 / TLS-ALPN-01 (the default)

The CA connects to your server on port 80 or 443 to check you own the name. Both ports must reach Caddy from
the internet (directly, through port forwarding, or through the [SSH tunnel](settings.md#tunnels)).

### DNS-01

The CA checks a TXT record that Caddy creates through your DNS provider's API. No inbound ports are needed, and
it is the only way to get **wildcard certificates**. Supported providers (31): ACME-DNS, Alibaba Cloud DNS, Azure DNS, Bunny, Cloudflare, ClouDNS, deSEC, DigitalOcean, DNSimple, DuckDNS, dynv6, Gandi, GoDaddy, Google Cloud DNS, Hetzner, Infomaniak, IONOS, Linode, Mail-in-a-Box, Namecheap, NameSilo, netcup, Netlify, Njalla, OVHcloud, Porkbun, PowerDNS, RFC 2136 (BIND, Knot and others), AWS Route 53, Tencent Cloud DNSPod and Vultr. Each needs its `caddy-dns` plugin; a provider whose plugin is missing is shown
disabled with a **Needs caddy-dns/…** badge.

Providers are a list in their own **DNS challenge providers** card: add one per DNS host or account. Each
wildcard certificate names the one it uses. Adding a provider doesn't make it the default.

> **Warning:** Give the DNS API token the smallest rights it needs (for Cloudflare: Zone → DNS → Edit, for the
> one zone only). The token is stored in CMDdy's database and is shown as `[redacted]` in diffs and exports.

## Wildcards

A wildcard certificate (`*.example.com`) covers every direct subdomain. Add the domain on the **Wildcards** tab;
hosts that are direct subdomains share the certificate instead of getting one each (Caddy 2.10 and newer).
`*.example.com` doesn't match `example.com` itself, so the wildcard's site block also obtains the bare domain (a
second certificate from the same DNS-01 provider) when no host serves it; a host on the bare domain, or on a
deeper name such as `a.b.example.com`, gets its own certificate with the wildcard's DNS-01 provider. If such a host also
has names outside the domain, it uses the global ACME settings; split it into two hosts to avoid that. Each wildcard shows the first
four hosts that use it; **+N more** opens the full list. Pick the DNS-01 provider per wildcard, **Renew** one on
demand, or **Delete** it (its issued certificate is moved to `cert-backups/`).

## Certificates

Every certificate in Caddy's storage, with names, issuer, key type, expiry, renewal status and the hosts that
use it. You can:

- **Export** a certificate, or its private key (admins only, recorded in the audit log);
- **Re-issue** or **Delete** a certificate (the old one is moved to `cert-backups/`);
- select several certificates and use **Bulk Actions** to export them (a zip of `.crt` files), re-issue them
  (Caddy restarts once) or delete them;
- **Import** a certificate from another source: paste or upload a PEM certificate (with its chain) and its
  unencrypted PEM private key (RSA, ECDSA or Ed25519). Convert DER and PKCS#12 (`.pfx`) files to PEM first.
  Caddy can't renew imported certificates, so CMDdy notifies before one expires;
- see warnings before any certificate expires.

### Why a certificate is not issued

The **Certificates in use** list also shows every HTTPS hostname that has no certificate yet:

- **Obtaining**: Caddy started or last tried less than 15 minutes ago.
- **Not issued**: Caddy logged an error for the name, or gave no sign of trying for 15 minutes.

CMDdy reads Caddy's certificate log lines (`tls.obtain`, `tls.renew`, `tls.issuance.*`) and shows the last error
for the name, or for the wildcard that covers it, under the status. The same goes for certificates that are
**Not renewing** or **Expired**, and the expiry notification includes the error too. Before it is shown, the
error is cleaned up: DNS provider credentials, e-mail addresses and long tokens are removed, URLs keep only
their scheme and host, and the text is cut to 300 characters. The errors are kept in memory, so they are empty
again after CMDdy restarts until Caddy tries again.

Common causes: the hostname does not point at this server, ports 80 and 443 do not reach Caddy (HTTP-01 and
TLS-ALPN-01), the DNS-01 token cannot edit the zone, or the CA's rate limit was hit.

## Local CA

Caddy's local CA signs certificates for internal names. Download its root certificate and install it on your
devices so their browsers trust those sites.

## Client Certificates

Hosts can require visitors to present a certificate from CMDdy's own client CA (mutual TLS). See [Client certificates](client-certificates.md).

## Related

- [Caddy security practices](caddy-security-practices.md#https-everywhere) · [Troubleshooting](troubleshooting.md#certificates-are-not-issued)
