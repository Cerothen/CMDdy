# Contributing to CMDdy

## Workflow

1. Open an issue first for anything larger than a small fix.
2. Work on a branch and open a pull request against `main`. CI does not start by itself: a maintainer runs it
   (Actions > CI > Run workflow), and it must pass before the merge.
3. Keep each pull request to one change, with tests for new behaviour.

## Web UI

Changes to the web UI follow [STYLEGUIDE.md](STYLEGUIDE.md) (layout, casing, theme tokens,
validation, tables, responsive rules). Its checklist (§10) is the review list for new UI.

## Commit messages

Use [Conventional Commits](https://www.conventionalcommits.org/):

```
<type>(<optional scope>): <summary in the imperative, no full stop>

<why the change is needed and anything a reviewer should know>
```

Types: `feat`, `fix`, `refactor`, `perf`, `test`, `docs`, `build`, `ci`, `chore`. Mark breaking changes with
`!` after the type (`feat!: ...`) and a `BREAKING CHANGE:` footer.

## Before you push

```sh
gofmt -l .                       # must print nothing
go vet ./...
go test -race ./...
golangci-lint run ./...          # v2, see .golangci.yml
govulncheck ./...
node --check frontend/static/js/app.js
```

The Caddyfile tests also check the output with real Caddy binaries. Build them once with
`test/caddy/build.sh`: it puts `caddy-stock` (no plugins) and `caddy-full` (every plugin in
`test/caddy/plugins.txt`) in `test/caddy/`, and the tests find them there. CI builds them in the
"Prepare test Caddy" job, caches them for a week, and every test job reuses that build. Tests skip when
the binaries are missing, unless `CMDDY_TEST_CADDY_REQUIRED` is set (as in CI). To use other binaries, set
`CADDY_STOCK_BIN` or `CADDY_FULL_BIN` (`CADDY_L4_BIN`, `CADDY_SEC_BIN` and `CADDY_WAF_BIN` still work).

Two more suites run in CI, both against the prebuilt `caddy-full`:

- `test/e2e` (`go test -tags e2e ./test/e2e`) starts CMDdy with a real Caddy and checks traffic through
  it: hosts with and without routes, forward auth, IP rules and access lists, fail2ban, rate limits, the web
  application firewall (per host and inherited), basic auth, unknown-host settings and refused configuration
  injection.
  Its `TestPortTunnel…` tests build real port agents, run them locally and send HTTP, HTTPS, HTTP/3
  (through the small client in `test/h3get`) and UDP through them, also after a restored backup and an upgrade from a
  release (needs its git tag); CI runs each one as its own job.
- `test/ui` runs Playwright browser tests against a running CMDdy (see `test/ui/README.md`).

Add or update tests with every change that needs them.

## Branches and releases

Work goes to the `dev` branch; `main` holds reviewed releases. Versions follow
[Semantic Versioning](https://semver.org/). To release, push the release notes as `docs/releases/<tag>.md`
(for example `docs/releases/v0.1.0-beta.3.md`, short lists under **New**, **Improved** and **Fixed**) to `dev`, and
add the same changes to [CHANGELOG.md](CHANGELOG.md). `.github/workflows/release.yml` then creates the tag on that
commit, tests and builds every binary and package (Windows, Linux, macOS and FreeBSD executables; .deb, .rpm,
Arch, Alpine, OPNsense and Flatpak packages) on GitHub, publishes them as a release (a pre-release when the tag
has a `-` suffix), and pushes the Docker image to GitHub Packages. Nobody has to create tags by hand. Pushing a
`v*` tag or running the workflow by hand with a tag also publishes; running it by hand without one is a dry run.

Updating `main` (merging a pull request from `dev`) publishes the full release: the version of the newest notes
file without its pre-release suffix (`v0.1.0-beta.2` becomes `v0.1.0`), with `docs/releases/v0.1.0.md` as notes if
it exists, otherwise the newest pre-release notes. If that tag already exists nothing is published.

## Security issues

Don't open a public issue. See [SECURITY.md](SECURITY.md).
