# Contributing to CMDdy

## Workflow

1. Open an issue first for anything larger than a small fix.
2. Work on a branch and open a pull request against `main`. CI must pass before it is merged.
3. Keep each pull request to one change, with tests for new behaviour.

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

The Caddyfile tests can also check the output with real Caddy binaries. Point these variables at them to run
those tests (CI does this):

| Variable | Caddy build |
| --- | --- |
| `CADDY_STOCK_BIN` | plain Caddy, no plugins |
| `CADDY_L4_BIN`, `CADDY_SEC_BIN`, `CADDY_FULL_BIN`, `CADDY_WAF_BIN` | Caddy with the plugins CMDdy supports (see `ci.yml`) |

Two more suites run in CI:

- `test/e2e` (`go test -tags e2e ./test/e2e`, needs `CADDY_FULL_BIN`) starts CMDdy with a real Caddy and checks
  traffic through it: proxying, IP lists, rate limits, the web application firewall, basic auth and refused
  configuration injection.
- `test/ui` runs Playwright browser tests against a running CMDdy (see `test/ui/README.md`).

Add or update tests with every change that needs them.

## Branches and releases

Work goes to the `dev` branch; `main` holds reviewed releases. Versions follow
[Semantic Versioning](https://semver.org/). Pushing a tag `vX.Y.Z` (`vX.Y.Z-beta.N` for a pre-release) runs
`.github/workflows/release.yml`, which tests and builds every binary and package (Windows, Linux, macOS and
FreeBSD executables; .deb, .rpm, Arch, Alpine, OPNsense and Flatpak packages) on GitHub, publishes them as a
release, and pushes the Docker image to GitHub Packages. Run it by hand (Actions → Release → Run workflow) for a
dry run that builds without publishing. Write the release notes in `docs/releases/<tag>.md` as short lists
under **New**, **Improved** and **Fixed**, and add the same changes to [CHANGELOG.md](CHANGELOG.md).

## Security issues

Don't open a public issue. See [SECURITY.md](SECURITY.md).
