# Third-party software and legal notices

The software, data and services CMDdy includes or uses, and the disclaimers and trademarks that apply.

## Included in the CMDdy executables

The executables are compiled with Go and statically include the Go standard library and these modules. All of
them are under permissive licenses that allow redistribution, and their full license texts and notices are in
**[THIRD_PARTY_LICENSES.md](../THIRD_PARTY_LICENSES.md)**, which ships with every download.

| Component | License | Used for |
| --- | --- | --- |
| Go standard library and runtime (The Go Authors) | BSD-3-Clause | Everything |
| golang.org/x/crypto, golang.org/x/sys (The Go Authors) | BSD-3-Clause | bcrypt, SSH client, system calls |
| golang.org/x/mod (The Go Authors) | BSD-3-Clause | Checking the Go toolchain download against sum.golang.org |
| modernc.org/sqlite (SQLite translated to Go) | BSD-3-Clause; SQLite itself is public domain | Databases |
| modernc.org/libc, mathutil, memory | BSD-3-Clause (libc includes musl libc code, MIT) | SQLite runtime |
| go.yaml.in/yaml/v3 (The YAML Project, Canonical Ltd. and others) | MIT and Apache-2.0 (NOTICE included) | config.yaml |
| github.com/coder/websocket (Coder) | ISC | Live dashboard updates (WebSocket) |
| github.com/oschwald/maxminddb-golang (Gregory J. Oschwald) | ISC | Reading GeoIP databases |
| github.com/pquerna/otp (Paul Querna) | Apache-2.0 (NOTICE included) | Two-factor codes (TOTP) |
| github.com/boombuler/barcode (Florian Sundermann) | MIT | Two-factor QR codes |
| github.com/go-webauthn/webauthn, go-webauthn/x | BSD-3-Clause | Passkeys |
| github.com/fxamacker/cbor/v2, github.com/x448/float16 | MIT | Passkeys (CBOR) |
| github.com/google/go-tpm | Apache-2.0 | Passkeys (TPM attestation) |
| github.com/golang-jwt/jwt/v5 | MIT | Passkeys metadata |
| github.com/go-viper/mapstructure/v2 | MIT | Passkeys dependency |
| github.com/crewjam/saml | BSD-2-Clause | SAML single sign-on |
| github.com/russellhaering/goxmldsig | Apache-2.0 | SAML signatures |
| github.com/beevik/etree | BSD-2-Clause | SAML XML |
| github.com/jonboulle/clockwork | Apache-2.0 | SAML dependency |
| github.com/dustin/go-humanize (Dustin Sallings) | MIT | SQLite dependency |
| github.com/google/uuid (Google Inc.) | BSD-3-Clause | SQLite dependency |
| github.com/remyoudompheng/bigfft (The Go Authors) | BSD-3-Clause | SQLite dependency |
| github.com/mattn/go-isatty (Yasuhiro Matsumoto) | MIT | SQLite dependency (Windows, macOS) |
| github.com/ncruces/go-strftime (Nuno Cruces) | MIT | SQLite dependency (Windows, macOS) |

The web interface (HTML, CSS and JavaScript) is CMDdy's own code and loads nothing from other sites. It embeds
validator.js (MIT), GridStack.js (MIT) and the Request History country map from
[@svg-maps/world](https://github.com/VictorCazanave/svg-maps/tree/master/packages/world) by Victor Cazanave,
based on the [MapSVG](https://mapsvg.com/maps/world) world map (CC BY 4.0, unmodified), with province
outlines made from [Natural Earth](https://www.naturalearthdata.com) data (public domain); see
`frontend/static/vendor/README.md`.

## Downloaded or built on your machine (not included in the download)

When you use these features, CMDdy downloads or builds third-party software on your machine. Each one is
under its own license, which you accept by using it. If you **redistribute** a Caddy executable built by the Build
Center, you must follow the licenses of Caddy and every plugin in it.

| Software | Source | License |
| --- | --- | --- |
| [Caddy](https://github.com/caddyserver/caddy) | built from source with xcaddy | Apache-2.0 |
| [xcaddy](https://github.com/caddyserver/xcaddy) | Go module proxy | Apache-2.0 |
| [Go toolchain](https://go.dev) | proxy.golang.org | BSD-3-Clause |
| Caddy plugins you select: [caddy-l4](https://github.com/mholt/caddy-l4), [caddy-maxmind-geolocation](https://github.com/porech/caddy-maxmind-geolocation), [caddy-fail2ban](https://github.com/Javex/caddy-fail2ban), [caddy-crowdsec-bouncer](https://github.com/hslatman/caddy-crowdsec-bouncer), [caddy-security](https://github.com/greenpau/caddy-security), [caddy-ratelimit](https://github.com/mholt/caddy-ratelimit), [caddy-remote-host](https://github.com/muety/caddy-remote-host), [coraza-caddy](https://github.com/corazawaf/coraza-caddy) with the [OWASP Core Rule Set](https://coreruleset.org), [caddy-dns providers](https://github.com/caddy-dns) | Go module proxy | See each project's LICENSE file |

## Data and services

- **DB-IP Lite** country or city database: *IP Geolocation by [DB-IP](https://db-ip.com)*, licensed under
  [Creative Commons Attribution 4.0](https://creativecommons.org/licenses/by/4.0/). The attribution is shown in
  Threat Blocking → GeoIP. Keep it if you show or publish data derived from it.
- **MaxMind GeoLite2:** *This product can use GeoLite2 data created by MaxMind, available from
  [https://www.maxmind.com](https://www.maxmind.com).* GeoLite2 is downloaded with your own MaxMind account and
  is subject to the [GeoLite2 End User License Agreement](https://www.maxmind.com/en/geolite2/eula), including
  its attribution and update requirements.
- **ACME certificate authorities** (Let's Encrypt, ZeroSSL): when you set an ACME email, Caddy requests
  certificates on your behalf and accepts the CA's terms, such as the
  [Let's Encrypt Subscriber Agreement](https://letsencrypt.org/repository/). You are responsible for following
  them, including rate limits.
- **CrowdSec, fail2ban, Nginx Proxy Manager, OpenSSH, PuTTY, ntfy, Discord, DNS providers and the apps named in
  presets** are separate products. CMDdy only talks to them, reads their files, or writes
  configuration for them. None of them is included or endorsed.


## Disclaimers

- **No warranty.** CMDdy is provided "as is", without warranty of any kind, express or implied,
  including merchantability, fitness for a particular purpose and non-infringement. In no event are the authors
  liable for any claim, damages or other liability arising from the software or its use. This includes downtime,
  data loss, security incidents, certificate problems or blocked visitors.
- **You run it at your own risk.** CMDdy changes how your web server answers the internet. Review
  configurations before applying them, keep backups, and test access rules. Bans, GeoIP filters and rate limits
  can lock out legitimate visitors, including you.
- **Security features reduce risk; they don't remove it.** Threat blocking, sign-in providers, IP lists and GeoIP
  rely on third-party data and software that can be wrong, incomplete or bypassed.
- **GeoIP data is approximate.** Country and province lookups can be wrong, and VPNs and proxies hide a visitor's location. LAN
  and private addresses always pass country filters.
- **Privacy.** Request history, logs, statistics and ban lists store visitors' IP addresses, approximate
  countries, paths and signed-in user names. Depending on where you and your visitors are, laws such as the GDPR
  or PIPEDA may apply. Set retention periods (Monitoring & Alerts → Request history and Statistics) that match your
  obligations, and tell your users if required.
- **Third-party terms.** You are responsible for complying with the licenses and terms of the software, data and
  services listed above.
- **Not affiliated.** CMDdy is not affiliated with, endorsed by or sponsored by the Caddy project, Stack
  Holdings GmbH, ZeroSSL, the Internet Security Research Group (Let's Encrypt), MaxMind, DB-IP, CrowdSec, the
  fail2ban project, Nginx Proxy Manager, or any product named in presets.


## Trademarks

Caddy® is a registered trademark of Stack Holdings GmbH. Let's Encrypt® is a trademark of the Internet Security
Research Group. MaxMind® and GeoLite2® are trademarks of MaxMind, Inc. Windows® is a trademark of Microsoft
Corporation. macOS® is a trademark of Apple Inc. Linux® is the registered trademark of Linus Torvalds. Raspberry
Pi® is a trademark of Raspberry Pi Ltd. All other product names, logos and brands are the property of their
respective owners. Their use here is for identification only and doesn't imply endorsement.
