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

## Releases

Versions follow [Semantic Versioning](https://semver.org/). Releases are tagged `vX.Y.Z` (`vX.Y.Z-beta.N` while
in beta) and every release has an entry in [CHANGELOG.md](CHANGELOG.md).

## Security issues

Don't open a public issue. See [SECURITY.md](SECURITY.md).
