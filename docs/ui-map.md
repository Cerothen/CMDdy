# Map of the interface

Every page, tab, card, section and setting in CMDdy: 16 pages, 822 settings and 268 buttons.
Choices are listed after a colon. What you see depends on your permissions, the plugins in your Caddy and the
other settings on the page.

This page is generated from the interface by `frontend/uimap/build.mjs`. Don't edit it by hand.

- [Dashboard & Performance](#dashboard--performance)
- [Sites & Routes](#sites--routes)
- [Template Library](#template-library)
- [Access Control](#access-control)
- [Threat Blocking](#threat-blocking)
- [Certificates & TLS](#certificates--tls)
- [Monitoring & Alerts](#monitoring--alerts)
- [DNS](#dns)
- [Proxy Settings](#proxy-settings)
- [CMDdy Settings](#cmddy-settings)
- [Build Center](#build-center)
- [Users & Permissions](#users--permissions)
- [Request History](#request-history)
- [Logs](#logs)
- [My Account](#my-account)
- [Help](#help)

## Dashboard & Performance

Address: `#/dashboard`

- Reset layout (button)
- Auto-Refresh: 2s · 5s · 10s · 30s · Off
- Customize (button)
- **Widgets**
  - *Caddy*
    - Caddy Supervisor
    - Caddy Performance
    - Per-Server Telemetry
    - Caddy Binary
    - Live Caddy Logs
    - Caddy Uptime
  - *Traffic*
    - Live Traffic
    - Requests per Second (Live)
    - Bandwidth (Live)
    - Total Requests
    - Active Connections
    - In-Flight Requests
    - Bandwidth Served
    - Requests (24 H)
    - Response Time (24 H)
    - Top Sites
    - Request Outcomes (Donut, 24 H)
    - Top Sites (Bar Chart)
    - Requests per Second (Big Number)
    - Average Latency (Big Number)
    - Requests by Country (Map)
  - *Health*
    - Backend Health
    - Backend Health (Donut)
  - *Sites & Certificates*
    - Hosts
    - Certificates
    - Certificate Status (Meter)
  - *SSH Tunnel*
    - SSH Tunnel
    - SSH Tunnel Log
  - *Security*
    - Threat Blocking
    - Why Was This Blocked?
  - *Host System*
    - System at a Glance
    - CPU Usage (Gauge)
    - Memory (Ring)
    - Storage Space
    - CPU History (Area Chart)
    - Memory History (Area Chart)
    - Network Throughput (Line Chart)
    - Load Average (Bars)
    - Host Information
    - CMDdy Process
    - Server Clock
  - *Local DNS*
    - Local DNS Servers
  - *Dynamic DNS*
    - Public IP
    - DDNS Updaters
    - Public IP Changes
  - *Notifications*
    - Recent Notifications
    - Notifications Sent (24 H)
- **Setup guide** (dialog)
  - *How will people reach your sites?*
  - Skip (button)
- **Backend Health Settings** (dialog)
  - Max Rows: 5 · 10 · 25 · 50 · All
  - Sort By: Name · State · Response · Outages (24h) · Down time (24h) · Last outage
  - Order: Descending · Ascending
  - Only Down Backends
- **Map Settings** (dialog)
  - Time Range: 6 hours · 24 hours · 7 days · 30 days
  - Outcome: All outcomes · Permitted · Blocked (any) · Sign-in required · Errors (4xx/5xx) · Backend down page · Maintenance page

## Sites & Routes

Address: `#/sites`

- **Configured hosts**
  - Has routes
  - Forward auth
  - Basic auth
  - caddy-security
  - IP access list
  - Rate limited
  - LAN only
  - IP list
  - GeoIP filter
  - WAF
  - Backend status: Any Backend Status · Up · Down · Not Monitored
  - Add Host (button)
  - Apply now (button)
  - Enable (button)
  - Disable (button)
  - Maintenance on (button)
  - Maintenance off (button)
  - Add tag... (button)
  - Remove tag... (button)
  - Export (as one file) (button)
  - Export (as zip) (button)
  - Colour... (button)
  - Delete (button)
  - Layer 4 (TCP/UDP) (button)
  - HTTP(S) (button)
  - Insert before (button)
  - Stats (button)
  - Edit (button)
- **Add or Edit Host** (dialog)
  - **General** (dialog tab)
    - *General*
      - Display name
      - Host type: Reverse proxy · Static files · Redirect · Custom block · Layer 4 (TCP/UDP) · Layer 4
      - Enabled
      - Hostnames (one per line)
      - Match protocol
      - Transport: TCP · UDP · TCP + UDP
    - *Listeners*
      - Add (button)
    - *Load balancer*
      - Load balancing policy: 12 choices
      - Name
      - Retry for up to
      - Wait between tries
      - Retries
      - Mark an upstream down after
      - For
      - Add (button)
      - Test upstreams (button)
    - *Path handling*
      - Strip path prefix (optional)
      - Prepend path prefix (optional)
    - *Upstream request headers*
      - Host
      - X-Real-IP
      - X-Forwarded-For
      - X-Forwarded-Proto
      - X-Forwarded-Host
      - X-Forwarded-Port
      - X-Forwarded-Prefix
      - Forwarded (RFC 7239)
      - Host header value
      - Extra request headers (one per line: Name value)
      - Response headers to clients (one per line)
      - WebSocket / streaming (no buffering)
      - Skip upstream TLS verification
      - Keep open connections through an Apply for
    - *Static files*
      - Root directory
      - Enable directory browsing
    - *Redirect*
      - Redirect To
      - Status Code: 301 Moved Permanently · 302 Found · 303 See Other · 307 Temporary Redirect · 308 Permanent Redirect
    - *Custom directives*
      - Directives inside the site block
    - *Status Page*
    - *L4 matching and upstream options*
      - Protocol matcher
      - Send PROXY protocol header upstream: No · v1 (text) · v2 (binary)
      - SNI server names (comma-separated, wildcards allowed)
      - ALPN protocols (comma-separated)
      - HTTP Host names (comma-separated)
      - Regular expression (matched against the first bytes)
      - Bytes to read before matching
      - Raw caddy-l4 matcher lines (inside the named matcher)
  - **Routes** (dialog tab)
    - Add route (button)
    - Enable (button)
    - Edit (button)
    - Delete (button)
  - **Certificates & TLS** (dialog tab)
    - *Certificate*
      - Certificate source: Automatic (global ACME / DNS-01 settings) · Internal CA (self-signed) · Custom certificate files · Off (HTTP only, no certificate)
      - Allowed TLS versions: Inherit global (ACME & DNS-01 page) · Caddy default (TLS 1.2 and 1.3) · TLS 1.2 and 1.3 (explicit) · TLS 1.3 only · TLS 1.2 only
      - On-Demand Issuance: Inherit global · Enabled · Disabled
      - Custom certificate
    - *HTTPS redirect and HSTS*
      - Force HTTPS: redirect HTTP to HTTPS
      - Send HSTS header for this host only (no includeSubDomains)
    - *Client Certificate*
      - Require Client Certificate: Off · Required
      - Allowed Clients
  - **Access Control** (dialog tab)
    - *IP access list*
      - Reusable allow / deny list
      - Convert the rules below into an access list (button)
    - *Client IP restrictions*
      - Only allow connections from LAN / private IP addresses
      - IP matcher: None · remote_ip (IPs / CIDRs) · remote_ip_list (list file in data dir)
      - Mode: Allow only these addresses · NOT: block these addresses
      - Addresses
    - *Authentication*
      - None
      - Forward auth
      - Basic auth group
      - caddy-security policy
      - Authorization policy
      - Forward auth provider
      - Basic auth group (reusable snippet)
    - *Rate limits*
      - Limits for this host: Global default (global limits) · Off · Global limits · This host's own limits only · Global limits plus this host's own
      - Add limit (button)
  - **Threat Blocking** (dialog tab)
    - *GeoIP Country Filter*
      - Mode: Inherit global · None (no country filter) · Only allow listed countries · Block listed countries
      - Countries
    - *fail2ban*
      - fail2ban Blocking: Inherit global (monitor and block) · Off · Monitor Only · Monitor and Block
      - Include Global Bans
      - Use different rules for this host
      - Allowed failures
      - Counting window
      - Ban length
      - Status codes that count as a failure (one per line)
      - Paths that count as a failure (one per line, optional)
      - Never Ban These IPs
      - External fail2ban Ban File
      - *Bans on This Host*
      - IP Address or CIDR Range
      - Applies To
      - Ban For: 15 minutes · 1 hour · 6 hours · 1 day · 7 days · 30 days · Permanent
      - Reason
      - Ban IP (button)
      - Search
      - Unban (button)
    - *CrowdSec*
      - CrowdSec Blocking: Inherit global (enabled) · Enabled · Disabled
      - AppSec: Inherit global (enabled) · Enabled · Disabled
      - Never Block These IPs
    - *Web application firewall*
      - Firewall: Global default · Off · Detect only (log, never block) · Block attacks
      - Paranoia level: Inherit · 1 (fewest false alarms) · 2 (fewest false alarms) · 3 (fewest false alarms) · 4 (fewest false alarms)
      - Anomaly threshold
      - Turn off rules
      - Extra directives
  - **Monitoring** (dialog tab)
    - *Backend health check*
      - Check type: Inherit global · HTTP Active (Caddy requests a path) · HTTP Passive (Caddy watches live traffic) · L4 Passive (Caddy watches live connections) · TCP Connect · Ping · Off
      - Target
      - Expected status
      - Check every
      - Timeout
      - A failure counts for
      - Failures before down
      - Responses that count as failures
    - *"Backend down" page*
      - Show the page: Global default (on) · On · Off
      - After the backend is down for
    - Check now (button)
    - *Maintenance mode*
      - In maintenance now
      - Or start at
      - End at
      - Message for visitors
      - Bypass addresses
    - *Status page*
      - Show on the status page: Status page default · Always show this host · Never show this host
      - Public name
      - Public description
    - *Request history*
      - Record requests to this host: Global setting (off) · Off: never record this host · Only these outcomes
      - Permitted
      - Client error (4xx)
      - Server error (5xx)
      - Sign-in required
      - Backend down page
      - Maintenance page
      - Blocked: fail2ban
      - Blocked: CrowdSec
      - Blocked: LAN only
      - Blocked: IP rule
      - Blocked: access list
      - Blocked: GeoIP
      - Blocked: rate limit
      - Blocked: other
  - **Notes & Tags** (dialog tab)
    - *Colour*
    - *Notes*
      - Notes
    - *Security tags*
      - Security tags, one per line
    - *Statistics API*
      - Statistics API: Follow the global setting · Share only the groups ticked below · Leave this host out
    - *Record Import Information*
  - **Advanced (Code)** (dialog tab)
    - Download (button)
  - Create host (button)
- **Add or Edit Layer 4 Route** (dialog)
  - Protocol matcher
  - Send PROXY protocol header upstream: No · v1 (text) · v2 (binary)
  - SNI server names (comma-separated, wildcards allowed)
  - ALPN protocols (comma-separated)
  - HTTP Host names (comma-separated)
  - Regular expression (matched against the first bytes)
  - Bytes to read before matching
  - Raw caddy-l4 matcher lines (inside the named matcher)
  - Upstream host / IP
  - Upstream port
  - Add route (button)
- **Add or Edit Route** (dialog)
  - **General** (dialog tab)
    - *Match*
      - Path matcher
      - Regular Expression
      - Route type: Reverse proxy · Static files · Redirect · Custom directives · Inherit from host
    - *Load balancer*
      - Load balancing policy: 12 choices
      - Name
      - Retry for up to
      - Wait between tries
      - Retries
      - Mark an upstream down after
      - For
      - Add (button)
    - *Path handling*
      - Strip path prefix
      - Prepend path prefix
    - *Upstream request headers*
      - Host
      - X-Real-IP
      - X-Forwarded-For
      - X-Forwarded-Proto
      - X-Forwarded-Host
      - X-Forwarded-Port
      - X-Forwarded-Prefix
      - Forwarded (RFC 7239)
      - Host header value
      - Extra request headers (one per line: Name value)
      - Response headers to clients (one per line)
      - WebSocket / streaming (no buffering)
      - Skip upstream TLS verification
      - Keep open connections through an Apply for
    - *Target*
      - Root directory
      - Directory browsing
      - Directives inside the handle block
    - *Redirect*
      - Redirect To
      - Status Code: 301 Moved Permanently · 302 Found · 303 See Other · 307 Temporary Redirect · 308 Permanent Redirect
  - **Access Control** (dialog tab)
    - *Where this route's access control comes from*
      - Inherit from the host
      - Use access control specific to this route
    - *IP access list*
      - Reusable allow / deny list
    - *Client IP restrictions*
      - Only allow connections from LAN / private IP addresses
      - IP matcher: None · remote_ip (IPs / CIDRs) · remote_ip_list (list file in data dir)
      - Mode: Allow only these addresses · NOT: block these addresses
      - Addresses
    - *Authentication*
      - None
      - Forward auth
      - Basic auth group
      - caddy-security policy
      - Forward auth provider
      - Basic auth group
      - Authorization policy
    - *Rate limits*
      - Limits for this route: Global default (global limits) · Off · Global limits · This route's own limits only · Global limits plus this route's own
      - Add limit (button)
    - *Threat blocking*
      - fail2ban: drop IPs banned on this host
      - Never ban these IPs here (one per line)
      - External fail2ban ban file
      - CrowdSec: block clients with a CrowdSec ban decision
      - Never block these IPs with CrowdSec here (one per line)
    - *GeoIP country filter*
      - Mode: Inherit global · None (no country filter) · Only allow listed countries · Block listed countries
      - Countries
  - **Threat Blocking** (dialog tab)
    - *Threat Blocking Source*
      - Inherit From the Host
      - Specific to This Route
    - *Web application firewall*
      - Firewall: Inherit from the host · Off · Detect only (log, never block) · Block attacks
      - Paranoia level: Inherit · 1 (fewest false alarms) · 2 (fewest false alarms) · 3 (fewest false alarms) · 4 (fewest false alarms)
      - Anomaly threshold
      - Turn off rules
      - Extra directives
  - **Monitoring** (dialog tab)
    - *Health check*
      - Check type: Inherit Parent (its global default) · HTTP Active (Caddy requests a path) · HTTP Passive (Caddy watches live traffic) · TCP Connect · Ping · Off
      - Target
      - Expected status
      - Check every
      - Timeout
      - A failure counts for
      - Failures before down
      - Responses that count as failures
    - *Request History*
      - Record Requests to This Route: Same as the host (off) · Off: never record this route · Only these outcomes
      - Permitted
      - Client error (4xx)
      - Server error (5xx)
      - Sign-in required
      - Backend down page
      - Maintenance page
      - Blocked: fail2ban
      - Blocked: CrowdSec
      - Blocked: LAN only
      - Blocked: IP rule
      - Blocked: access list
      - Blocked: GeoIP
      - Blocked: rate limit
      - Blocked: other
  - **Notes** (dialog tab)
    - *Notes*
      - Notes
  - **Advanced (Code)** (dialog tab)
  - Add route (button)
- **Insert or Edit Custom Directives** (dialog)
  - Caddyfile directives
  - Insert block (button)
- **Host Statistics** (dialog)
  - Check backend now (button)
  - Clear history (button)
  - *Requests*
  - *Errors*
  - *Bandwidth*
  - *Response Time*
  - *Backend Uptime*
  - *WebSocket Connections*
  - *Backend Outages*
  - *Recent Caddy Errors*
  - Clear errors (button)
  - *Top Server Error Paths*
- **Import from another proxy** (dialog)
  - Import from: Caddyfile · Nginx Proxy Manager
  - File
  - Or paste it
  - Preview (button)
  - Enable the imported hosts right away
  - Import selected hosts (button)
- **Colour for Selected Hosts** (dialog)

## Template Library

Address: `#/templates`

- **Template Library**
  - New template (button)
  - Import
  - Export selected (button)
  - Export library (button)
  - Category
  - Kind: Hosts and routes · Host templates · Route templates
- **Host templates**
  - Use (button)
  - Copy & edit (button)
- **Route templates**
  - Use (button)
  - Copy & edit (button)
- **New From Template** (dialog)
  - Add to Host
  - Create (button)
- **New host from a template** (dialog)
- **Edit Template** (dialog)
  - **Template** (dialog tab)
    - Name
    - Template Type: host · route
    - Description
    - Variables
    - Settings (JSON, the same fields as the API; write {{name}} where a variable goes. See the Fields reference tab.)
  - **Fields reference** (dialog tab)

## Access Control

Address: `#/access`

### Access Control: Forward Auth

Address: `#/access/forward`

- **Forward Auth Providers**
  - Add Provider (button)
  - Edit (button)
  - Delete (button)
- **Add or Edit Forward Auth Provider** (dialog)
  - Start from a preset: 11 choices
  - Provider Name
  - Auth Server URL
  - Verify URI Path
  - Headers to Copy
  - Pass-Through Paths
  - Sign-In Redirect
  - Extra forward_auth Lines
  - Health-Check This Server
  - Health Check Path
  - Create provider (button)

### Access Control: Basic Auth

Address: `#/access/basic`

- **Basic Auth Groups**
  - Add Group (button)
  - Edit (button)
  - Delete (button)
- **Add or Edit Basic Auth Group** (dialog)
  - Group Name
  - User Source: Inline (stored by CMDdy) · External .basicauth file in the data directory
  - Users
  - Add user (button)
  - File Name
  - File Contents
  - Create group (button)

### Access Control: IP Access Lists

Address: `#/access/ip`

- **IP Access Lists**
  - Add Access List (button)
  - Refresh lists (button)
  - Edit (button)
  - Delete (button)
- **Add or Edit IP Access List** (dialog)
  - Name
  - Description
  - Refresh Every (Hours)
  - Add rule (button)
  - When No Rule Matches: Allow the client · Deny the client
  - Denied Clients Get: 403 Forbidden · 404 Not Found (hide the site) · Connection closed
  - Match the real client IP from trusted proxies (client_ip) instead of the connecting address
  - Create list (button)

### Access Control: caddy-security

Address: `#/access/security`

- **Sign-In Portals**
  - Add portal (button)
  - Edit (button)
  - Delete (button)
- **Authorization Policies**
  - Add policy (button)
  - Edit (button)
  - Delete (button)
- **Local Accounts**
  - Add Account (button)
  - Change (button)
  - Delete (button)
- Advanced: extra lines in the global security block
- **Add or Edit Sign-In Portal** (dialog)
  - Name
  - Portal Hostname
  - Cookie Domain
  - Stay Signed in For
  - Local Accounts
  - Default Role
  - Admin Emails
  - *Identity Providers*
  - Name
  - Type: 11 choices
  - Realm
  - Client ID
  - Client Secret
  - Scopes
  - Discovery URL
  - Domain / Tenant
  - Extra Lines
  - Remove provider (button)
  - Add identity provider (button)
  - Extra portal lines
  - Create portal (button)
- **Add or Edit Authorization Policy** (dialog)
  - Name
  - Portal
  - Allowed Roles
  - Accept Bearer Tokens
  - Pass Signed-In User to Backend
  - Extra policy lines
  - Create policy (button)
- **Add or Edit Local Account** (dialog)
  - User Name
  - Email
  - Password
  - Roles
  - Create account (button)

### Access Control: Rate Limits

Address: `#/access/ratelimit`

- **Global Rate Limits**
  - Add Limit (button)
  - Apply to Every Host on Global Default
  - Add limit (button)
  - Jitter (%)
  - Clean-Up Interval

## Threat Blocking

Address: `#/threats`

### Threat Blocking: Overview

Address: `#/threats/overview`

- **Why Was This Blocked?**
  - Host
  - Client IP
  - Path
  - Method: GET · POST · PUT · PATCH · DELETE · HEAD · OPTIONS
  - Country
  - Test (button)
- **Watching**
- **fail2ban Bans**
  - IP Address or CIDR Range
  - Applies To
  - Ban For: 15 minutes · 1 hour · 6 hours · 1 day · 7 days · 30 days · Permanent
  - Reason
  - Ban IP (button)
  - Status: Active · Lifted or Expired · All
  - Applies To: Any · All Hosts
  - Source: Any · Failed Requests · Scanner · Manual
  - Ban Length: Any · Temporary · Permanent
  - Search

### Threat Blocking: fail2ban

Address: `#/threats/fail2ban`

- **Banning**
  - *Enforcement*
    - Ban IPs Automatically
    - Block Banned IPs on Every Host
    - Banned Clients Get: Connection closed · 403 Forbidden
  - *Repeat Offenders*
    - Longest Ban
  - *Exceptions and Extra Bans*
    - Never Ban These IPs
    - External fail2ban Ban File
    - Never Ban LAN / Private Addresses
- **Failed Requests**
  - *What Counts as a Failure*
    - Status Codes
    - Paths
  - *When to Ban*
    - Allowed Failures
    - Counting Window
    - Ban Length
    - A Ban Applies To: All fail2ban hosts · Only the host where it failed
- **Scanner Detection**
  - *When to Ban*
    - Ban Scanners Automatically
    - Counting Window
    - Ban Length
    - Group Addresses By: Off · /8 to /32 (/24 recommended)
  - *Known Scanners*
    - Ban Known Scanner Agents
    - Scanner Agents
  - *Probe Requests*
    - Requests Before a Ban
    - Probe Paths
    - Count Missing .php Pages
  - *Sweeps*
    - Missing Paths
    - Unknown Host Requests
    - Go Easier on Active Visitors

### Threat Blocking: CrowdSec

Address: `#/threats/crowdsec`

- **CrowdSec Decisions**
  - Look Up an IP
  - Check (button)
  - Ban an IP or Range
  - For: 1 hour · 4 hours · 1 day · 7 days · 30 days
  - Reason
  - Ban (button)
- **CrowdSec Connection**
  - Test connection (button)
  - Use CrowdSec on Every Host
  - Local API URL
  - Bouncer API Key
  - Decision Pull Interval
  - Machine ID
  - Machine Password
  - Default Ban Length: 1 hour · 4 hours · 1 day · 7 days · 30 days
  - Blocked Clients Get: 403 Forbidden · Connection closed
  - Never Block These IPs
  - *AppSec (WAF)*
    - Use AppSec on Every Host
    - AppSec URL
    - If AppSec Is Unreachable: Fail Closed (block requests) · Fail Open (allow requests)
  - *Access Log*

### Threat Blocking: Web Firewall (WAF)

Address: `#/threats/waf`

- **Web Application Firewall**
  - Default for Hosts: Off · Detect only (log, never block) · Block attacks
  - Paranoia Level: 1 · 2 · 3 · 4
  - Anomaly Threshold
  - Turn Off Rules Everywhere
  - Extra Directives
- **Firewall Events**
  - Blocked Only
  - Explain (button)
  - Remove (button)

### Threat Blocking: GeoIP

Address: `#/threats/geoip`

- **GeoIP Database**
  - *Database File*
    - Refresh database (button)
    - Database Path
    - Automatic Updates: Never · Every day · Every 4 days · Every 7 days · Every 14 days · Every 30 days
  - *DB-IP Lite*
    - Download DB-IP Lite (button)
  - *MaxMind GeoLite2*
    - MaxMind Account ID
    - License Key
    - Level of Detail: Country · City (adds provinces and states)
    - Download GeoLite2 (button)
  - *Attribution*
- **Provinces of Past Requests**
  - Fill In Past Requests (button)
- **Global Country Filter**
  - *Country Filter*
    - Mode: None (no global filter) · Only allow listed countries · Block listed countries
    - Countries
    - Blocked Clients Get: 403 Forbidden · Connection closed

## Certificates & TLS

Address: `#/certs`

### Certificates & TLS: ACME & DNS-01

Address: `#/certs/acme`

- **Global TLS, ACME & DNS-01**
  - *ACME Issuance*
    - ACME Registration Email
    - Certificate Authority: None: local certificates only · Let's Encrypt (production) · Let's Encrypt (staging) · ZeroSSL
    - Default DNS-01 Provider
    - DNS Resolvers
  - *Certificate Lifetime & Renewal*
    - Let's Encrypt Certificate Lifetime: Classic: 90 days (default) · TLS server profile (Let's Encrypt's newer default) · Short-lived: about 6 days
    - Renewal Threshold
  - *TLS Versions*
    - Allowed TLS Versions: Caddy default (TLS 1.2 and 1.3) · TLS 1.2 and 1.3 (explicit) · TLS 1.3 only · TLS 1.2 only
  - *On-Demand TLS*
    - Use on-demand TLS for hosts that inherit this setting
    - Rate Limit Interval
    - Rate Limit Burst
- **DNS Challenge Providers**
  - Add provider (button)
  - Edit (button)
  - Delete (button)
- **Add or Edit DNS-01 Provider** (dialog)
  - Name
  - Provider (more fields follow, depending on the choice)
  - Add provider (button)

### Certificates & TLS: Certificates

Address: `#/certs/certs`

- **Certificates in Use**
  - Check now (button)
- **Imported Certificates**
  - Import (button)
  - Delete (button)
- **Certificates in Storage**
  - Export .crt (zip) (button)
  - Re-issue (button)
  - Delete (button)
  - Details (button)
- **Import a certificate** (dialog)
  - Name
  - Certificate (PEM)
  - Upload the certificate file
  - Private Key (PEM)
  - Upload the private key file
  - Import certificate (button)

### Certificates & TLS: Wildcards

Address: `#/certs/wildcards`

- **Wildcard Certificates**
  - Domain
  - Notes (Optional)
  - DNS-01 Provider
  - Add wildcard certificate (button)
  - Disable (button)
  - Renew (button)
  - Delete (button)

### Certificates & TLS: Storage

Address: `#/certs/storage`

- **Certificate Storage**
  - Storage Folder Override

### Certificates & TLS: Local CA

Address: `#/certs/localca`

- **Caddy Local CA**
  - Export root certificate (button)

### Certificates & TLS: Client Certificates

Address: `#/certs/clientca` (admins only)

- **Client Certificates**
  - Enable Client Certificates
  - Default Lifetime (Days)
- **Client CA**
  - Download CA (button)
  - Replace CA (button)
- **Issued Certificates**
  - Issue certificate (button)
  - Revoke (button)
  - Delete (button)
  - Download (button)
- **Issue a client certificate** (dialog)
  - User
  - Common Name
  - Lifetime (Days)
  - PKCS#12 Password
  - Certificate Signing Request (PEM)
  - Issue certificate (button)
  - PKCS#12 Password
  - Download .p12 (button)
  - Download key (PEM) (button)
  - Download certificate (PEM) (button)

## Monitoring & Alerts

Address: `#/monitoring`

### Monitoring & Alerts: Health Checks

Address: `#/monitoring/health`

- **Backend Health Checks**
  - *Default Check*
    - Default Check Type: TCP Connect (default) · HTTP Passive (Caddy watches live traffic) · Ping · Off (only hosts that choose a check)
  - *HTTP Active*
    - Check Every
    - Timeout
    - Expected Status
  - *HTTP Passive*
    - A Failure Counts For
    - Failures Before Down
    - Responses That Count as Failures
  - *TCP Connect*
    - Check Every
    - Timeout
    - Failed Checks Before Down
  - *Ping*
    - Check Every
    - Timeout
    - Failed Checks Before Down
- **Down Page and Reload**
  - Preview down page (button)
  - Show Backend Down Page
  - Show After Down For
  - Page Heading
  - Page Auto-Refresh
  - Page Message
  - Custom Page HTML
  - Reload Caddy Automatically: Add the page to the running Caddyfile only (default) · Reload only if there are no other unapplied changes · Reload and apply all pending changes · Off: no automatic reload

### Monitoring & Alerts: Notifications

Address: `#/monitoring/notify`

- **Channels**
  - Add Provider (button)
  - Edit When to Notify (button)
  - Enable (button)
  - Disable (button)
  - Delete (button)
  - Edit (button)
  - Send test (button)
- **Notification History**
  - *Retention*
    - Keep History (Days)
- **Recently Sent**
- **Add or Edit Provider** (dialog)
  - **Connection** (dialog tab)
    - Provider (more fields follow, depending on the choice)
    - Name
    - Enabled
    - *Connection*
  - **When to Notify** (dialog tab)
    - *Hosts and Backends*
      - A backend goes down
      - A backend comes back up
      - A sign-in (forward auth) server goes down
      - A sign-in server comes back up
      - A host suddenly returns many server errors (5xx)
      - A host goes into or out of maintenance
      - 5xx Spike Threshold
      - 5xx Spike Share (%)
    - *Certificates*
      - A certificate is close to expiry and not renewed
      - Certificate Expiry Warning (Days)
    - *Bans*
      - New fail2ban bans (sent as a digest)
      - Collect New Bans For
    - *Caddy and Configuration*
      - Caddy crashes or stops restarting
      - Applying the configuration fails
      - The Caddyfile was changed outside CMDdy
      - A new CMDdy release is available (Settings > Updates)
    - *Network and SSH Tunnel*
      - The SSH tunnel stays down for a minute, comes back up, is refused or is slow
      - A Local DNS server sync fails (CMDdy Settings > Local DNS)
      - The public IP changes (CMDdy Settings > Dynamic DNS)
      - A DDNS update fails
    - *Server Resources*
      - CPU use on the server stays high
      - Memory use on the server stays high
      - A disk on the server is nearly full
      - High CPU (%)
      - High Memory (%)
      - High Use Lasting
      - Storage Nearly Full (%)
    - *Delivery*
      - Repeat Window
  - **Notes & Colour** (dialog tab)
    - *Colour*
      - Colour: None · Accent · Info · Warning · Danger · Pending · Muted
    - *Notes*
      - Notes
  - **History** (dialog tab)
  - Send test (button)
  - Add channel (button)
- **When to Notify (Several Channels)** (dialog)
  - *Hosts and Backends*
    - Backend Down: No Change · Enabled · Disabled
    - Backend Up: No Change · Enabled · Disabled
    - Sign-In Down: No Change · Enabled · Disabled
    - Sign-In Up: No Change · Enabled · Disabled
    - 5xx Spike: No Change · Enabled · Disabled
    - Maintenance: No Change · Enabled · Disabled
    - 5xx Spike Threshold
    - 5xx Spike Share (%)
  - *Certificates*
    - Certificate Expiry: No Change · Enabled · Disabled
    - Certificate Expiry Warning (Days)
  - *Bans*
    - New Bans: No Change · Enabled · Disabled
    - Collect New Bans For
  - *Caddy and Configuration*
    - Caddy Crash: No Change · Enabled · Disabled
    - Apply Failed: No Change · Enabled · Disabled
    - Caddyfile Changed: No Change · Enabled · Disabled
    - Update Available: No Change · Enabled · Disabled
  - *Network and SSH Tunnel*
    - SSH Tunnel: No Change · Enabled · Disabled
    - Local DNS: No Change · Enabled · Disabled
    - IP Changed: No Change · Enabled · Disabled
    - DDNS Failed: No Change · Enabled · Disabled
  - *Server Resources*
    - High CPU: No Change · Enabled · Disabled
    - High Memory: No Change · Enabled · Disabled
    - Storage Nearly Full: No Change · Enabled · Disabled
    - High CPU (%)
    - High Memory (%)
    - High Use Lasting
    - Storage Nearly Full (%)
  - *Delivery*
    - Repeat Window
  - Apply to channels (button)

### Monitoring & Alerts: Statistics

Address: `#/monitoring/stats`

- **Statistics History**
  - Condense now (button)
  - Keep Minute Detail For
  - Keep Hour Detail For
  - Keep Day Detail For
  - Delete Weeks Older Than
  - Condense Every Hour

### Monitoring & Alerts: Statistics API

Address: `#/monitoring/statsapi`

- **Statistics API**
  - Global Read-Only Statistics Key
  - *Global Statistics*
  - *Per-Host Statistics*
  - Only Allow These Addresses
  - Make a new token (button)
- **How to Call It**
  - Token
  - Try "Global only" now (button)

### Monitoring & Alerts: Status Page

Address: `#/monitoring/status`

- **Public Status Page**
  - Preview (button)
  - *Publishing*
    - Enable Status Page
    - Edit Status Host (button)
  - *Content*
    - Title
    - Intro Text
    - Footer Text
    - Show Uptime Percentages
    - Show Response Times
    - Show Last Updated Time
  - *Appearance*
    - Theme: Dark · Light · Follow the visitor's system
    - Accent Colour
    - Reload Every
    - Logo URL
    - Custom CSS
  - *Services Shown*
    - Hosts by Default: Include all hosts (every enabled host with a health check) · Include none (only hosts set to show)
- **Add or Edit Status Page Entry** (dialog)
  - Show on Status Page: Status page default · Always show this host · Never show this host
  - Public Name
  - Public Description

### Monitoring & Alerts: Request History

Address: `#/monitoring/reqlog`

- **Request History**
  - Record Requests
  - Keep Requests For
  - At Most (Rows)
  - Keep Query Strings
  - Keep User Agent and Referrer
  - Record These Outcomes
  - Permitted
  - Client error (4xx)
  - Server error (5xx)
  - Sign-in required
  - Backend down page
  - Maintenance page
  - Blocked: fail2ban
  - Blocked: CrowdSec
  - Blocked: LAN only
  - Blocked: IP rule
  - Blocked: access list
  - Blocked: GeoIP
  - Blocked: rate limit
  - Blocked: other
  - Delete all recorded requests (button)

## DNS

Address: `#/dns`

### DNS: Local DNS

Address: `#/dns/localdns` (admins only)

- **LAN Address**
  - IP Mode: Detected · Entered
  - IPv4 Address
  - IPv6 Address
- **DNS Servers**
  - Sync all now (button)
  - Add Server (button)
  - Sync now (button)
  - Edit (button)
- **Managed Records**
- **Not Managed by CMDdy**
- **Add or Edit Server** (dialog)
  - **Connection** (dialog tab)
    - Provider (more fields follow, depending on the choice)
    - Name
    - Enabled
    - *Connection*
      - URL
    - *Address Override*
      - IPv4 Address
      - IPv6 Address
  - **Hosts** (dialog tab)
    - *Hosts*
      - Host Selection: All Hosts Except Those Picked · Only the Hosts Picked
      - Hosts
    - *Wildcards*
      - Wildcards
  - **Schedule** (dialog tab)
    - *Schedule*
      - Sync Interval
      - Sync After Apply
  - **Notes** (dialog tab)
    - *Notes*
      - Notes
  - Test connection (button)
  - Add server (button)

### DNS: Dynamic DNS

Address: `#/dns/ddns` (admins only)

- **Public IP**
  - Check IP now (button)
  - Update all now (button)
  - *Schedule*
    - Check Interval
    - Re-Send Every (Hours)
    - Keep IP History (Days)
    - Cross-Check
- **IP Lookup Providers**
  - Add Lookup (button)
  - Test (button)
  - Edit (button)
- **DDNS Updaters**
  - Add Updater (button)
  - Update now (button)
  - Edit (button)
- **Recent IP Changes**
- **Add or Edit Lookup** (dialog)
  - *Lookup*
    - Name
    - Type: Web Request · SSH Tunnel End
    - IP Version: IPv4 · IPv6
    - URL
    - Method: GET · POST
    - Timeout (Seconds)
    - Headers
    - Body
  - *Reading the IP*
    - Read IP With: Auto · Regex · JSON Path
    - Pattern
    - Allow Internal IPs
    - Enabled
  - Test lookup (button)
  - Add lookup (button)
- **Add or Edit Updater** (dialog)
  - *Updater*
    - Name
    - Method: DNS Host API · DynDNS2 · Custom URL (more fields follow, depending on the choice)
    - Enabled
  - *Connection*
    - Credentials
    - Zone
    - DNS Host
  - *Records*
    - IPv4 Records
    - IPv6 Records
    - IP Lookup
    - TTL (Seconds)
  - *Notes*
    - Notes
  - *Records It Sets*
  - Preview (button)
  - Add updater (button)

## Proxy Settings

Address: `#/settings`

### Proxy Settings: Caddy

Address: `#/settings/caddy`

- **Caddy Supervisor**
  - Start Caddy (button)
  - Apply & Reload (button)
  - Stop Caddy (button)
  - Caddy stats (button)
- **Caddy Process**
  - Upload Caddy... (button)
  - Download official Caddy (button)
  - *Caddy Binary*
    - Delete (button)
    - Modules (button)
    - Use (button)
  - *Start & Restart*
    - Start Caddy with CMDdy
    - Restart Caddy on Crash
    - Restart Attempts
    - Delay Before the First Restart
  - *Resources*
    - Memory Limit
  - *Logging*
    - Caddy Log File: Off · Standard (text) · JSON
    - Access Log File: Off · Standard (text) · JSON
    - CMDdy Log File: Off · Standard (text) · JSON
- **Listening Ports**
  - *Ports*
    - HTTP Port
    - HTTPS Port
  - *HTTPS Upgrade*
    - Force HTTPS for Every Host
- **Trusted Proxies**
  - *Trusted Addresses*
    - Addresses
- **Applying Changes**
  - *Review*
    - Review Changes Before Applying
- **Caddy stats** (dialog)
  - **Caddy Performance**
    - CPU (10s) (button)
    - Heap (button)
    - Goroutines (button)
    - Allocs (button)

### Proxy Settings: Tunnels

Address: `#/settings/tunnel`

- **Tunnels**
  - Tunnel stats (button)
  - Enabled
  - *Connection*
    - Tunnel Type: Native SSH [TCP] · WireGuard [TCP/UDP] (SSH Controlled) · CMDdy Agent [TCP/UDP] (Manual Remote Install) · OpenSSH [TCP] (Separate Binary) · PLink [TCP] (Separate Binary)
    - Remote Host
    - SSH Port
    - User Name
    - WireGuard UDP Port
    - Pass Visitor IPs to Caddy
    - Tunnel Log File: Off · Standard (text) · JSON
  - *WireGuard Interface*
    - Show (button)
    - Regenerate (button)
    - Compress Agents with UPX
  - *Agents*
    - Add Agent (button)
    - Manage (button)
    - Reconnect (button)
  - *Authentication*
    - SSH Key (Recommended)
    - Password
    - Private Key File
    - Or Paste a Private Key
    - Password
    - Set up key login (button)
  - *Ports to Forward*
    - Add the ports my hosts use (button)
    - Add Port (button)
    - Edit (button)
    - Delete (button)
  - *Keeping It Alive*
    - SSH Keep-Alive Every (Seconds)
    - Wait Before Reconnecting (Seconds)
  - *Speed & Alerts*
    - Encryption Cipher: Automatic (AES-GCM with AES hardware, otherwise ChaCha20) · AES-128-GCM · AES-256-GCM · ChaCha20-Poly1305 · AES-128-CTR (older servers)
    - Round-Trip Alert (ms)
    - Round-Trip Check
    - Check Every (Seconds)
    - Reconnect After Failed Checks
    - Tunnel Check Port
  - *Server Host Key*
  - Reconnect now (button)
  - Forget host key (button)
- **Add or Edit Port to Forward** (dialog)
  - Protocol: TCP · UDP
  - Note
  - Agents
  - *Remote*
    - Bind Address
    - Listen Port
  - *Local Destination*
    - Destination
    - IP Address
    - Port
  - Update Port (button)
- **CMDdy Agent** (dialog)
  - *Forwarded Ports*
  - Connection: WireGuard [TCP/UDP] · WebSocket [TCP]
  - Agent Type: Dedicated (This CMDdy Only) · Shared (Several CMDdy Instances)
  - OS and Architecture
  - Name
  - Hostname or IP
  - Agent Port
  - URL Path
  - Receive Unmatched Traffic
  - *Set Up on the Server*
  - Disable (button)
  - Download Agent (button)
  - Download Config (button)
  - Download (button)
  - Rebuild (button)
  - Delete (button)
- **Download Shared Agent** (dialog)
  - OS and Architecture
  - Download (button)
- **WireGuard Interface** (dialog)
- **Regenerate WireGuard Interface** (dialog)
  - Subnet
  - Type REGENERATE to Confirm
  - Regenerate (button)
- **Tunnel stats** (dialog)
  - **Tunnel Status**
    - *Recent Drops*
  - **Tunnel History**
    - Port

### Proxy Settings: Error Pages

Address: `#/settings/errors`

- **Page Storage**
  - *Custom HTML*
    - Store Custom HTML Pages on Disk
- **Unknown Hosts**
  - Preview (button)
  - *Response*
    - Response: Caddy default (empty response) · 404 Not Found (plain text) · Built-in page · Custom HTML · Redirect to a custom destination · No response (close the connection)
  - *Page*
    - Title
    - Message
  - *Custom HTML*
    - HTML
  - *Custom HTML File*
    - File Path
  - *Redirect*
    - Redirect Destination
- **401 Unauthorized**
  - Preview (button)
  - *Response*
    - Response: Caddy default (plain text) · Built-in page · Custom HTML · Redirect
  - *Page*
    - Title
    - Message
  - *Custom HTML*
    - HTML
  - *Custom HTML File*
    - File Path
  - *Redirect*
    - Redirect Destination
- **403 Forbidden**
  - Preview (button)
  - *Response*
    - Response: Caddy default (plain text) · Built-in page · Custom HTML · Redirect
  - *Page*
    - Title
    - Message
  - *Custom HTML*
    - HTML
  - *Custom HTML File*
    - File Path
  - *Redirect*
    - Redirect Destination
- **404 Not Found**
  - Preview (button)
  - *Response*
    - Response: Caddy default (plain text) · Built-in page · Custom HTML · Redirect
  - *Page*
    - Title
    - Message
  - *Custom HTML*
    - HTML
  - *Custom HTML File*
    - File Path
  - *Redirect*
    - Redirect Destination
- **429 Too Many Requests**
  - Preview (button)
  - *Response*
    - Response: Caddy default (plain text) · Built-in page · Custom HTML · Redirect
  - *Page*
    - Title
    - Message
  - *Custom HTML*
    - HTML
  - *Custom HTML File*
    - File Path
  - *Redirect*
    - Redirect Destination
- **500 Internal Server Error**
  - Preview (button)
  - *Response*
    - Response: Caddy default (plain text) · Built-in page · Custom HTML · Redirect
  - *Page*
    - Title
    - Message
  - *Custom HTML*
    - HTML
  - *Custom HTML File*
    - File Path
  - *Redirect*
    - Redirect Destination
- **502 Bad Gateway**
  - Preview (button)
  - *Response*
    - Response: Caddy default (plain text) · Built-in page · Custom HTML · Redirect
  - *Page*
    - Title
    - Message
  - *Custom HTML*
    - HTML
  - *Custom HTML File*
    - File Path
  - *Redirect*
    - Redirect Destination
- **503 Service Unavailable**
  - Preview (button)
  - *Response*
    - Response: Caddy default (plain text) · Built-in page · Custom HTML · Redirect
  - *Page*
    - Title
    - Message
  - *Custom HTML*
    - HTML
  - *Custom HTML File*
    - File Path
  - *Redirect*
    - Redirect Destination
- **504 Gateway Timeout**
  - Preview (button)
  - *Response*
    - Response: Caddy default (plain text) · Built-in page · Custom HTML · Redirect
  - *Page*
    - Title
    - Message
  - *Custom HTML*
    - HTML
  - *Custom HTML File*
    - File Path
  - *Redirect*
    - Redirect Destination
- **Page Variables**

## CMDdy Settings

Address: `#/cmddy`

### CMDdy Settings: Updates

Address: `#/cmddy/updates` (admins only)

- **CMDdy Version**
  - Check for updates (button)
  - Update now (button)
- **Update Check**
  - When a New Release Is Out
  - Channel
  - Check Every
- **Recent Releases**
  - Install (button)

### CMDdy Settings: Web UI

Address: `#/cmddy/webui`

- **Sites & Routes List**
  - Notes
  - Badges (status, tags, TLS, access...)
  - Ports
  - Host type
  - Destination (upstream arrow or root folder)
  - Quick stats bar
  - Show Nested Routes
- **Web UI Connection**
  - Download local CA certificate (button)

### CMDdy Settings: Single Sign-On

Address: `#/cmddy/sso` (admins only)

- **Single Sign-On**
  - CMDdy Public URL
  - Hide Password Form
- **Identity Provider**
  - Test (button)
  - Remove (button)
  - Button Label
  - ID
  - Enabled
  - IdP Metadata URL
  - Or IdP Metadata XML
  - Username Attribute
  - Groups Attribute
  - Issuer URL
  - Client ID
  - Client Secret
  - Extra Scopes
  - Username Claim
  - Groups Claim
  - Create Account on First Sign-In
  - Role of New Accounts: viewer · editor · admin
  - Allowed Groups
  - Group → Role Mapping
- Add OpenID Connect provider (button)
- Add SAML provider (button)

### CMDdy Settings: History & Backup

Address: `#/cmddy/history`

- **Configuration History**
  - Snapshots to Keep
  - View changes (button)
  - Restore (button)
- **Full Backup**
  - Include Configuration History
  - Include GeoIP Database
  - Include Caddy Builds
  - Download full backup (button)
- **Restore a Backup**
  - Restore a backup... (button)
- **Reset to a Fresh Install**
  - Reset CMDdy... (button)
- **Restore a backup** (dialog)
  - Backup File
  - Upload and check (button)
  - *Parts to Restore*
    - Hosts, Routes & Access Control
    - Threat Blocking
    - Certificates & DNS Providers
    - Tunnels
    - Local DNS & Dynamic DNS
    - Notifications
    - Error Pages
    - Monitoring Settings
    - Caddy Settings
    - Build Center Plugins
    - GeoIP Database
    - Caddy Builds
    - Users & Sign-In
    - Statistics
    - Listening Ports
    - Superuser Sign-In
  - Keep Tunnels, Local DNS and Dynamic DNS Turned Off
  - Restore (button)
- **Reset CMDdy to a fresh install** (dialog)
  - Code from your authenticator app
  - Delete everything and reset (button)

## Build Center

Address: `#/build`

- **Build Caddy to Get Started**
  - Download official Caddy (button)
  - Upload Caddy... (button)
- **Current Caddy Binary**
  - Re-check (button)
  - Choose binary... (button)
- **Build Tools**
  - Clean up build files (button)
- **Plugin Modules (xcaddy)**
  - Select all feature plugins (button)
  - Select everything (button)
  - Clean up Build Files Afterwards
  - Get from caddyserver.com... (button)
  - Build Caddy (button)
  - Search plugins
  - Go Module Path
  - Version (Optional)
  - Add module (button)
  - Remove (button)
- **Upload a Caddy executable** (dialog)
  - Caddy Executable
  - Upload and check (button)
- **Get Caddy from caddyserver.com** (dialog)
  - Upload Caddy... (button)
  - Open Download Page (button)

## Users & Permissions

Address: `#/users`

- **Users**
  - Add User (button)
  - Remove 2FA device (button)
  - Edit (button)
  - Delete (button)
- **Groups**
  - Add Group (button)
  - Edit (button)
  - Delete (button)
- **Add or Edit User** (dialog)
  - Username
  - Password
  - Role: Admin (everything, including users) · Editor (can change everything except users) · Viewer (can look; edits hosts only where a tag allows)
  - Groups
  - Dashboard: From role / groups · No access · View · View and edit
  - Sites & Routes: From role / groups · No access · View · View and edit
  - Access Control: From role / groups · No access · View · View and edit
  - Threat Blocking: From role / groups · No access · View · View and edit
  - ACME & DNS-01 (Certificates & TLS): From role / groups · No access · View · View and edit
  - Certificates (Certificates & TLS): From role / groups · No access · View · View and edit
  - Settings, Monitoring and threat-blocking options: From role / groups · No access · View · View and edit
  - Build Center: From role / groups · No access · View · View and edit
  - Logs: From role / groups · No access · View · View and edit
  - Request History: From role / groups · No access · View · View and edit
  - Audit Log: From role / groups · No access · View · View and edit
  - Start / stop / apply Caddy: From role / groups · No access · View · View and edit
  - *Special Permissions*
    - Unblock only: remove fail2ban and CrowdSec bans (without other Threat Blocking edits)
    - Edit the users of inline basic auth groups (not file-based groups, and nothing else in Access Control)
  - *Hosts by Security Tag*
    - Everything
    - General
    - Routes
    - Certificates & TLS
    - L4 Matching
    - Access Control & Threat Blocking
    - Monitoring
    - Notes & Tags
    - Add host permission (button)
  - *Account*
    - Theme
    - Language: 13 choices
    - Remove two-factor sign-in (button)
    - Revoke (button)
  - Create user (button)
- **Add or Edit Group** (dialog)
  - Name
  - Description
  - Members
  - *Areas of the App*
    - Dashboard: Not set (member's role decides) · No access · View · View and edit
    - Sites & Routes: Not set (member's role decides) · No access · View · View and edit
    - Access Control: Not set (member's role decides) · No access · View · View and edit
    - Threat Blocking: Not set (member's role decides) · No access · View · View and edit
    - ACME & DNS-01 (Certificates & TLS): Not set (member's role decides) · No access · View · View and edit
    - Certificates (Certificates & TLS): Not set (member's role decides) · No access · View · View and edit
    - Settings, Monitoring and threat-blocking options: Not set (member's role decides) · No access · View · View and edit
    - Build Center: Not set (member's role decides) · No access · View · View and edit
    - Logs: Not set (member's role decides) · No access · View · View and edit
    - Request History: Not set (member's role decides) · No access · View · View and edit
    - Audit Log: Not set (member's role decides) · No access · View · View and edit
    - Start / stop / apply Caddy: Not set (member's role decides) · No access · View · View and edit
  - *Special Permissions*
    - Unblock only: remove fail2ban and CrowdSec bans (without other Threat Blocking edits)
    - Edit the users of inline basic auth groups (not file-based groups, and nothing else in Access Control)
  - *Hosts by Security Tag*
    - Everything
    - General
    - Routes
    - Certificates & TLS
    - L4 Matching
    - Access Control & Threat Blocking
    - Monitoring
    - Notes & Tags
    - Add host permission (button)
  - Create group (button)

## Request History

Address: `#/requests`

- All (button)
- Public (button)
- LAN (button)
- Time: 15 min · 1 hour · 6 hours · 24 hours · 7 days · 30 days · All · Custom…
- From
- To
- Host
- Hostname
- Outcome: All outcomes · Permitted · Blocked (any) · Sign-in required · Errors (4xx/5xx) · Backend down page · Maintenance page
- Status
- Method: Any · GET · POST · PUT · PATCH · DELETE · HEAD · OPTIONS
- Client IP
- Country
- Province
- Path
- User
- Slower Than (ms)
- Search Anything
- Sort: Newest first · Oldest first · Slowest first · Status
- Export CSV (button)
- Export JSON (button)
- Retention settings (button)
- **Request details** (dialog)
  - *Why was this blocked?*
  - Same host (button)
  - Same client IP (button)
  - Unban (button)
  - Ban IP (button)

## Logs

Address: `#/logs`

### Logs: Audit Log

Address: `#/logs/audit`

- **Audit Trail**

### Logs: Caddy Logs

Address: `#/logs/caddy`

- Live
- Auto-Scroll
- Download (button)
- Host
- Lowest Level: Everything · Info and above · Warnings and errors · Errors only
- Type
- Contains

### Logs: Tunnel Logs

Address: `#/logs/tunnel`

- Live
- Auto-Scroll
- Download (button)
- Host
- Lowest Level: Everything · Info and above · Warnings and errors · Errors only
- Type
- Contains

## My Account

Address: `#/account`

### My Account: Sign-In Security

Address: `#/account/security`

- **Two-Factor Sign-In**
  - Manage two-factor sign-in (button)
- **Passkeys**
  - Remove (button)
  - Add a passkey (button)
- **Client Certificates**
  - Download (button)
- **Theme**
  - Colour theme
- **Language**
  - Language: 12 choices
- **Two-factor sign-in** (dialog)
  - Set up two-factor sign-in (button)
  - Turn on (button)
  - Copy codes (button)
  - Turn off (button)
  - Remove my device without a code (admin) (button)

### My Account: API Tokens

Address: `#/account/tokens`

- **API Tokens**
  - Revoke (button)
- **New Token**
  - Name
  - Expires: in 30 days · in 90 days · in a year · never
  - Scopes: none · view · edit
  - Everything: view (button)
  - Admin Scope
  - Create token (button)

### My Account: API Reference

Address: `#/account/api`

- **API Reference**
  - Download OpenAPI 3.1 file (button)

## Help

Address: `#/help`
