# Layer 4 (TCP/UDP) hosts

A **Layer 4 host** proxies raw TCP or UDP connections instead of HTTP requests. Use it for SSH, databases, game
servers, DNS, WireGuard, RDP and anything else that is not a website. Layer 4 needs the
[caddy-l4](https://github.com/mholt/caddy-l4) plugin; without it the type is greyed out with a **Needs caddy-l4**
badge. See [Build Center](build-center.md).

## How it is configured

On the host's **General** tab:

| Setting | Meaning |
| --- | --- |
| **Match protocol** | What a connection must look like to be sent to this host (see below). `any` takes every connection on the port. |
| **Transport** | TCP, UDP, or TCP + UDP. One transport applies to the whole host: every listener and every upstream uses it. |
| **Listeners** | Ports to accept connections on (1–65535), each with an on/off switch and a note. |
| **Upstreams** | Backends (host and port), each with an on/off switch and a note. Several are load balanced. |
| **PROXY protocol** | Send a PROXY protocol v1 or v2 header to the upstream so it sees the client's real address. |

> **Note:** With **TCP + UDP**, Caddy listens on both, but connects to the upstreams over TCP. For a service
> whose backend must also receive UDP (DNS, many game servers), make two hosts: one TCP and one UDP.

## Match protocols

| Matcher | Use |
| --- | --- |
| `any` | Every connection on the port |
| `tls` | TLS connections, optionally by **SNI** (server name) and **ALPN** |
| `quic` | QUIC (UDP), optionally by SNI and ALPN |
| `http` | Plain HTTP, optionally by Host header |
| `ssh`, `rdp`, `postgres`, `openvpn`, `wireguard`, `dns`, `socks4`, `socks5`, `xmpp`, `winbox` | The named protocol |
| `proxy_protocol` | Connections that start with a PROXY protocol header |
| `regexp` | The first bytes match a regular expression |
| `custom` | Your own caddy-l4 matcher |

Several L4 hosts can share one port with different matchers: for example SSH and TLS on the same port, sent
to different backends. Hosts sharing a port are tried in list order. A Layer 4 port cannot also be a port
Caddy serves web hosts on.

## L4 routes

An L4 host can have routes, each with its own matcher and upstream. Use this to split one port between services
inside a single host.

## Access and threat blocking for L4

- **LAN only** and **IP lists** work on L4 hosts (`remote_ip` matchers).
- **CrowdSec** has a Layer 4 matcher, so banned addresses are refused before a connection is proxied.
- HTTP-only features (basic auth, forward auth, the web firewall, rate limits, GeoIP by request) do not apply.

## Ports shared with HTTP sites

An L4 host can listen on a port the HTTP(S) sites also use (for example SSH and RDP on 443). Two listeners can't
bind one port, so CMDdy writes those L4 routes as a `layer4` **listener wrapper** of Caddy's HTTP server on that
port. Each new connection is checked against the L4 matchers first; connections none of them match continue to
the normal HTTP/TLS handling and the site blocks.

```caddyfile
{
	servers :443 {
		listener_wrappers {
			layer4 {
				@h5 ssh
				route @h5 {
					proxy 10.0.0.10:22
				}
				# Connections no route above matches continue to Caddy's HTTP/TLS handling
			}
			tls
		}
	}
}
```

- On a shared port an L4 host (or route) needs a protocol matcher that leaves other traffic alone: SSH, RDP,
  TLS or HTTP **with** a hostname, a regular expression, and so on. CMDdy refuses to save `any`, plain `tls` or
  plain `http` there, because it would take every connection from the sites.
- The other ports of the same host stay ordinary `layer4` servers.
- UDP works the same way: on an HTTPS port (where Caddy serves HTTP/3 over QUIC) UDP L4 routes become a
  `layer4` entry under `packet_conn_wrappers`, and flows they don't match go on to HTTP/3.
- Because L4 matching always happens first, **Sites & Routes** lists Layer 4 hosts in their own group above the
  HTTP(S) hosts. Hosts can be reordered only within their group.

## When Caddy lacks caddy-l4

L4 hosts are kept but left out of the Caddyfile. The host card says **Can't start**, the dashboard and the
apply dialog list them under the missing plugin, and new hosts can't pick the Layer 4 type until a Caddy with
caddy-l4 is built in the Build Center.

## Example: SSH on a public port

```caddyfile
{
	layer4 {
		:2222 {
			@ssh ssh
			route @ssh {
				proxy tcp/10.0.0.9:22
			}
		}
	}
}
```

In CMDdy: a Layer 4 host with **Match protocol** `ssh`, **Transport** TCP, a listener on `2222` and an upstream
`10.0.0.9` port `22`.

**Official documentation:** [caddy-l4](https://github.com/mholt/caddy-l4) (matchers, handlers and the Caddyfile
syntax CMDdy writes for Layer 4 hosts).

## Related

- [Sites and hosts](sites-and-hosts.md) · [Configuration examples](examples.md#ssh-and-a-tls-service-on-the-same-port)
