# Templates

Templates are reusable starting points for hosts and routes. The **Template library** shows them as a list, like
Sites & Routes, with a search box and a category filter.

![Template library](screenshots/templates.png)

## Built-in app templates

About 50 templates for common self-hosted apps are included, grouped by category (media, home automation,
files, development, security, networking and more). Examples: Jellyfin, Plex, Home Assistant, Nextcloud, Immich,
Vaultwarden, Grafana, Proxmox, UniFi, Matrix, Gitea/Forgejo, Paperless-ngx, the *arr apps, MeshCentral, RustDesk
and Headscale.

A template fills in the right ports, WebSocket support, health checks and paths that must skip sign-in, and can
create required routes with the host (for example Matrix's `/.well-known` route).

Use one from **Sites & Routes → ⋯ → New host from a template**, or from the row's **Use** button in the library.
Built-in templates cannot be changed, but **Copy & edit** makes your own copy to change.

## Your own templates

- **Save as template** in a host's menu on Sites & Routes saves the host and its routes as a template.
- **New template** in the library starts an empty one.
- Access lists, basic auth groups and sign-in providers referenced by a template are matched by name, so
  templates move cleanly between installations.
- Export a single template, a selection, or the whole library as JSON, and import them on another CMDdy.

## Variables

A template can ask for values when it is used. Variables are listed one per line:

```text
name | Label | default | required
```

For example:

```text
host | Hostname | media.example.com | required
backend | Backend address | 192.168.1.20 | required
port | Backend port | 8096
```

Write `{{host}}`, `{{backend}}` and `{{port}}` anywhere in the template's settings. Variables used in the
settings but not listed are added automatically.

## The template editor

The editor has two tabs:

| Tab | What it holds |
| --- | --- |
| **Template** | Name, description, whether it makes a host or a route, the variables, and the settings as JSON (the same fields as the API) |
| **Fields reference** | A searchable list of every field you can put in the settings, what it means, and whether it applies to hosts, routes or both |

Fields you leave out get their normal defaults. The **Fields reference** is the place to look up a setting's
exact name, for example `l4_matcher`, `lan_only`, `health` or `waf`. The easiest way to start is from a
working host: **Save as template**, then edit the copy.

## Related

- [Sites and hosts](sites-and-hosts.md) · [Routes](routes.md) · [Configuration examples](examples.md)
