# AGENTS.md

- Layout: `cmd/autosre` (entrypoint, subcommands), `internal/<area>` (packages), `migrations/` (embedded SQL).
- Checks before a PR: `make test`, `make lint`, `make build`, `pre-commit run --all-files`. Unit tests only (`make test` runs `go test -short`); no live services. Postgres integration tests skip under `-short` and run in CI (`make test-integration` needs Docker).
- Tests that start an HTTP server bind `127.0.0.1:0` and stop it before returning.
- Migrations: new numbered file per change (`NNNN_description.sql`), never edit a released one, guard every `CREATE` with `IF NOT EXISTS`. Do not rename `migrations.LockName`.
- Config: add the YAML key, its `AUTOSRE_` env override and a test together; secrets come from the environment only.
- Logging: `log/slog`, structured key/value pairs; never log credentials, alert label values or hostnames above debug.
- Comments: one line, why not what.
- CI calls `IUCLabs/workflows` at a release tag; bump the tag rather than copying workflow steps in.
- Releases: `make patch|minor|major` from `main` (it really tags; never run it, or `make -n` on it, from an agent).
- Agents never merge, approve or force-push.
