# Users and permissions

CMDdy has its own accounts, separate from the sign-in providers you use to protect your sites
([Access control](access-control.md)). Manage them on **Users & Permissions** (admins only). Each person manages
their own sign-in security on **My account** (click your username badge at the bottom of the sidebar).

## The superuser

The account in `config.yaml` (`username` and `password_hash`) always exists and is an admin. It is the way back
in if everything else fails. Change its password with `cmddy --hash-password` (see
[Getting started](getting-started.md#1-start-cmddy-and-sign-in)).

## Roles and groups

| Role | Can |
| --- | --- |
| **Admin** | Everything, including users, single sign-on, exporting private keys and secrets |
| **Editor** | Change hosts and settings and apply them |
| **Viewer** | Look, but not change |

**Groups** refine this with an access level (none, view or edit) for each area (Sites & Routes, Access Control,
Threat Blocking, Certificates, Monitoring, Settings, Build Center, Logs…). Host access can also be limited by
**security tag**, optionally to parts of a host, so a team can manage only their own sites.

## Two-factor sign-in and passkeys

- **Two-factor sign-in** with any TOTP authenticator app, with one-time recovery codes. Admins can reset it for
  a user who lost their device.
- **Passkeys** (WebAuthn): sign in with Windows Hello, Touch ID, Android, iOS or a security key, without a
  password. Passkeys need the web interface opened by a **hostname over HTTPS**, not an IP address.

## Single sign-on

**Settings → Single sign-on** connects CMDdy to an **OpenID Connect** or **SAML 2.0** provider. New users can be
created automatically with a default role; you can limit sign-in to some groups and map provider groups to
CMDdy roles.

## API tokens

Personal tokens (`cmddy_pat_…`) are created on **My account → API tokens**, with an expiry and a scope:
read-only, read-write or admin. A token can never do more than its owner. Send it as a header:

```sh
curl -H "Authorization: Bearer $TOKEN" https://cmddy.lan:8443/api/hosts
```

The **API reference** tab on My account lists every endpoint with examples; the OpenAPI 3.1 document is at
`/api/openapi.json`.

![API tokens](screenshots/api-tokens.png)

## Audit log

Every change, sign-in, failed sign-in, key export and Caddyfile export is recorded on the **Audit Log** tab of the **Logs** page with
the user and time.

## Related

- [CMDdy's own security](security.md) · [Application settings](settings.md)
