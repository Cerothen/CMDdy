# Security policy

CMDdy manages the web server that faces the internet and stores certificate keys, DNS API tokens and admin
sign-ins, so security reports are welcome and handled first.

## Reporting a vulnerability

**Please do not open a public issue.** Report it privately through GitHub:
[Security → Report a vulnerability](https://github.com/Cerothen/CMDdy/security/advisories/new).

Include what you found, the CMDdy version or commit, how to reproduce it, and what an attacker could do with it.
You can expect:

- an acknowledgement within **3 working days**;
- an assessment and a planned fix date within **10 working days**;
- a fix released and a GitHub security advisory published, crediting you unless you ask otherwise.

Please give us a reasonable time to release a fix before you disclose the issue publicly (90 days at most).

## Supported versions

CMDdy is in **beta**. Only the latest release and the `main` branch get security fixes.

## Scope

In scope: the CMDdy executable and web interface, its API, sign-in (passwords, TOTP, passkeys, OIDC, SAML, API
tokens), permission checks, the generated Caddyfile (for example, configuration injection), the Build Center,
the SSH tunnel client and the packages in `packaging/`.

Out of scope: vulnerabilities in Caddy itself or in Caddy plugins (report those to their projects), and attacks
that need an admin account or write access to the data folder.

## How CMDdy is checked

- The CI and CodeQL workflows, started by hand before a release, run `go vet`, the test suite (with the race detector), `golangci-lint`,
  `govulncheck`, `gosec` and CodeQL. See [`.github/workflows`](.github/workflows).
- Tests walk every registered API route to check that it needs a session and that read-only users cannot change
  anything.
- Dependabot keeps Go modules, GitHub Actions and the Docker base image current.
- **No independent security audit has been done yet.** Treat CMDdy as beta software: keep its web interface off
  the public internet (see [CMDdy's own security](docs/security.md)).
