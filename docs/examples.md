# Configuration examples

Each recipe shows what to set in CMDdy and a **simplified** version of the Caddyfile it produces. The real file
has more comments and CMDdy's own logging; open **Advanced (Code)** on a host to see its exact block.

## A simple reverse proxy

A web app on `192.168.1.20:8080`, published as `app.example.com` with a public certificate.

1. **Sites & Routes → + Add Host**, type **Reverse proxy**.
2. Hostnames: `app.example.com`.
3. Upstreams: `http` · `192.168.1.20` · `8080`.
4. **Certificates & TLS → ACME & DNS-01**: an ACME email (once for the whole installation).
5. Save, Apply.

```caddyfile
{
	email admin@example.com
}

app.example.com {
	reverse_proxy http://192.168.1.20:8080
}
```

## A LAN-only admin panel

Proxmox on `192.168.1.5:8006` (which uses its own self-signed HTTPS), reachable only from home.

1. Host `proxmox.example.com`, upstream `https` · `192.168.1.5` · `8006`.
2. **Proxy options → skip upstream TLS verification** (Proxmox's own certificate is self-signed).
3. **Access Control → LAN only**.

Or start from the **Proxmox** template, which does both.

```caddyfile
proxmox.example.com {
	@outside not remote_ip private_ranges
	abort @outside
	reverse_proxy https://192.168.1.5:8006 {
		transport http {
			tls_insecure_skip_verify
		}
	}
}
```

## Load balancing with failover

Two copies of an app; use the first and fall back to the second.

1. Upstreams: `10.0.0.11:3000` and `10.0.0.12:3000`.
2. **Load balancer → Policy**: `first`. **Passive health**: 3 failures, 30s.
3. **Monitoring → Health check**: HTTP, path `/health`, expect 200.

```caddyfile
app.example.com {
	reverse_proxy 10.0.0.11:3000 10.0.0.12:3000 {
		lb_policy first
		max_fails 3
		fail_duration 30s
	}
}
```

## A static site

1. Type **Static site**, hostname `www.example.com`, root `/srv/www`.
2. Optional: **Directory browsing**.

```caddyfile
www.example.com {
	root * /srv/www
	file_server
}
```

## One host, two backends by path

`app.example.com` serves the front end from `10.0.0.5:3000` and the API from `10.0.0.6:8080` without the
`/api` prefix. See [Routes](routes.md#example).

## A sign-in in front of an app (Authentik)

1. **Access Control → Forward auth → + Add provider**, preset **Authentik**, with the outpost address.
2. On the host: **Access Control → Forward auth** → that provider.
3. Optional pass-through paths for the app's own API, for example `/api/*`.

```caddyfile
app.example.com {
	reverse_proxy /outpost.goauthentik.io/* http://authentik:9000
	forward_auth http://authentik:9000 {
		uri /outpost.goauthentik.io/auth/caddy
		copy_headers X-Authentik-Username X-Authentik-Groups X-Authentik-Email
		trusted_proxies private_ranges
	}
	reverse_proxy http://10.0.0.7:8080
}
```

## Wildcard certificate with Cloudflare DNS-01

Many subdomains, one certificate, no inbound ports needed for validation.

1. **Build Center**: build Caddy with `caddy-dns/cloudflare`.
2. **Certificates & TLS → ACME & DNS-01**: provider **Cloudflare**, API token (Zone → DNS → Edit).
3. **Certificates & TLS → Wildcards**: add `example.com` and pick the provider.
4. Add hosts such as `a.example.com` and `b.example.com` as usual; they share `*.example.com`.

```caddyfile
# Wildcard certificate for *.example.com and example.com (DNS-01). Hosts under example.com reuse it.
*.example.com, example.com {
	tls {
		dns cloudflare <token>
	}
	abort
}

a.example.com {
	reverse_proxy 10.0.0.21:80
}

b.example.com {
	reverse_proxy 10.0.0.22:80
}
```

The `*.example.com` block exists so that Caddy gets the wildcard certificate; each host keeps its own block and
Caddy (2.10 and newer) serves it with the wildcard certificate instead of getting one per host. Subdomains
without a host of their own reach the `*.example.com` block and are refused.

## SSH and a TLS service on the same port

With caddy-l4, several Layer 4 hosts can share one port and pick connections by protocol. Here port `4443`
carries SSH to a bastion host and TLS for `vpn.example.com` to a VPN server.

1. **Layer 4 host** "SSH": Match protocol `ssh`, Transport TCP, listener `4443`, upstream `10.0.0.9:22`.
2. **Layer 4 host** "VPN": Match protocol `tls`, SNI `vpn.example.com`, Transport TCP, listener `4443`,
   upstream `10.0.0.10:443`.

```caddyfile
{
	layer4 {
		:4443 {
			@ssh ssh
			route @ssh {
				proxy tcp/10.0.0.9:22
			}
			@vpn tls sni vpn.example.com
			route @vpn {
				proxy tcp/10.0.0.10:443
			}
		}
	}
}
```

> **Note:** A Layer 4 port cannot also be one of the ports Caddy serves your web hosts on (80 and 443 by
> default), because only one listener can own a port.

See [Layer 4 hosts](layer4.md).

## A UDP game server

1. **Layer 4 host**, Match protocol `any`, Transport **UDP**.
2. Listener `27015`, upstream `10.0.0.30:27015`.

```caddyfile
{
	layer4 {
		udp/:27015 {
			route {
				proxy udp/10.0.0.30:27015
			}
		}
	}
}
```

## Publishing CMDdy itself safely

To reach CMDdy from outside without exposing port 8443:

1. Start CMDdy with `--listen 127.0.0.1:8443`.
2. Add a host `cmddy.example.com`, upstream `https` · `127.0.0.1` · `8443`, **skip upstream TLS verification**
   (or trust CMDdy's local CA).
3. **Access Control**: a sign-in provider, or an IP access list with your addresses. Do not leave it open.
4. Turn on **fail2ban** and **rate limits** for the host.
5. Turn on two-factor sign-in for every CMDdy user.

## Related

- [Sites and hosts](sites-and-hosts.md) · [Templates](templates.md) ·
  [Caddy security practices](caddy-security-practices.md)
