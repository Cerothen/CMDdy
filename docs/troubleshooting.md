# Troubleshooting

## I forgot the admin password

Run `cmddy --hash-password 'new-password'`, paste the printed hash into `password_hash` in `config.yaml`, and
restart CMDdy. Or delete `config.yaml` (keep a copy if you changed other settings) and restart to get a new
random password.

## Only the Build Center is visible

No Caddy executable was found. Build one in the [Build Center](build-center.md), or set `caddy_bin` in
`config.yaml` to an existing Caddy.

## An option is greyed out, or a section title says "Needs …"

The running Caddy lacks the plugin named on the badge. Hover the badge to see the module, then add it in the
[Build Center](build-center.md#missing-plugins). An option that is already on stays editable so you can turn it
off.

## A field is outlined in red and Save does nothing

The field fails its input check (for example a port outside 1–65535, a space in a hostname, or an invalid IP
address). Hover the field or read the message under it; a notice also names the field when you press Save.

## Apply fails

The review shows Caddy's own error message, and the previous configuration stays active. Common causes:

- A typo in your own lines on a host's **Advanced (Code)** tab. **Show where each line comes from** helps.
- Two hosts using the same hostname and port.
- A port already used by another program. Check the **Logs** page.

## "Not all configured features are running" on the dashboard

Your settings use plugins the running Caddy lacks. Press **Build Caddy with these plugins**, or keep running
without those features (your settings are kept).

## Certificates are not issued

1. Set an ACME email on **Certificates & TLS → ACME & DNS-01**. Without it Caddy uses its local CA on purpose.
2. Make sure ports 80 and 443 reach this machine from the internet, and the DNS record points at it. Or set a
   [DNS provider](certificates-tls.md#dns-01).
3. Check the **Logs** page for messages from the ACME client.
4. If you hit Let's Encrypt rate limits while testing, switch to the staging CA for a while.

## Visitors get 502 Bad Gateway

Caddy cannot reach the upstream. Use **Test upstreams** in the host editor, check the backend is running, and
check firewalls between Caddy and the backend. For HTTPS backends with self-signed certificates turn on **skip
upstream TLS verification**. Turn on the [backend down page](monitoring.md#backend-down-page) to show a clean
503 instead.

## Somebody is blocked and should not be

Use the **Threat Blocking → Overview** tester with their IP, path and country. It names the rule that decides.
Then unban them on the fail2ban tab, remove a CrowdSec decision, add a whitelist entry, or add a WAF rule
exclusion.

## The import missed something

Read the notes on each imported host: anything that could not be converted is listed there, and sites that could
not be represented exactly become custom hosts that keep the original directives. See
[Importing](importing.md).

## SSH tunnel: "only listens on the server's loopback"

Set `GatewayPorts clientspecified` in the server's `sshd_config`, restart sshd, and choose **Reconnect now**.

## The browser warns about the web interface certificate

Download the CA from **Settings → Web UI** (or `https://<host>:8443/ui-ca.crt`) and trust it, or set
`tls_cert_file` and `tls_key_file` in `config.yaml`.

## Passkeys cannot be added

Passkeys need the web interface opened by a hostname over HTTPS, not by an IP address.

## Packages: the service does not start

`systemctl status cmddy` and `journalctl -u cmddy -b` (Alpine: `rc-service cmddy status` and
`/var/log/cmddy/cmddy.log`). Check that `/var/lib/cmddy` belongs to the `cmddy` account.

## Where are the logs?

The **Caddy Logs** tab of the **Logs** page shows the last 5,000 Caddy and supervisor lines live; **Tunnel Logs** shows the SSH tunnel. Turn on [log files](monitoring.md#log-files) to keep them across restarts. On Linux also `journalctl -u cmddy`.

## Related

- [Getting started](getting-started.md) · [Application settings](settings.md)
