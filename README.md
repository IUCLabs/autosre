# autosre

Kubernetes operator that turns Alertmanager alerts and scheduled log/metric checks into deduplicated issues, human-approved plans and pull requests.

Today it is an HTTP server with probes and metrics that migrates its Postgres schema at startup, records Alertmanager alerts in an inbox and folds them into deduplicated incidents. It also serves a typed issue API: callers send structured fields, and autosre validates, sanitises, renders and files the issue through a pluggable provider (GitHub today). Incidents do not raise issues by themselves; the API is the only producer.

## Run

```
make build
AUTOSRE_DATABASE_URL=postgres://autosre:...@localhost:5432/autosre?sslmode=disable \
  ./bin/autosre serve --config config.example.yaml
```

| Endpoint | Purpose |
| --- | --- |
| `GET /healthz` | Liveness; does not check dependencies. |
| `GET /readyz` | Readiness; pings Postgres, fails while shutting down. |
| `GET /metrics` | Prometheus metrics, including `autosre_build_info`. |
| `POST /api/v1/alertmanager` | Alertmanager webhook intake (payload version 4); only mounted when `AUTOSRE_WEBHOOK_TOKEN` is set. |
| `POST /api/v1/issues` | Queue an issue ([Issue API](#issue-api)); only mounted when a provider is configured and `AUTOSRE_API_TOKEN` is set. |
| `GET /api/v1/issues/{ref}` | Read an issue's state back. |

On SIGTERM the server fails readiness but keeps serving for `shutdown_delay`, so probes see the 503 and the Service drops the pod before the listener closes; it then drains in-flight requests for up to `shutdown_timeout`. A second SIGTERM or SIGINT exits immediately. Set the pod's `terminationGracePeriodSeconds` above `shutdown_delay` + `shutdown_timeout`.

The image's entrypoint is the `autosre` binary with no default command (it prints usage and exits 2), matching the ko-built release image; the Deployment must pass `args: ["serve"]`.

## Configure

A YAML file (`--config` or `AUTOSRE_CONFIG`); every key can be overridden by an environment variable. Unknown keys are an error.

| Key | Env | Default |
| --- | --- | --- |
| `listen_addr` | `AUTOSRE_LISTEN_ADDR` | `:8080` |
| `log_level` | `AUTOSRE_LOG_LEVEL` | `info` (`debug`, `info`, `warn`, `error`) |
| `log_format` | `AUTOSRE_LOG_FORMAT` | `json` (`json`, `text`) |
| `shutdown_delay` | `AUTOSRE_SHUTDOWN_DELAY` | `5s` (`0` disables; otherwise at least `1s`) |
| `shutdown_timeout` | `AUTOSRE_SHUTDOWN_TIMEOUT` | `30s` (at least `1s`) |
| - | `AUTOSRE_WEBHOOK_TOKEN` | unset (webhook disabled); env only, surrounding whitespace trimmed, at least 16 characters |
| `webhook_max_body_bytes` | `AUTOSRE_WEBHOOK_MAX_BODY_BYTES` | `4194304` (at least `1024`) |
| `alertmanager_urls` | `AUTOSRE_ALERTMANAGER_URLS` (comma-separated) | empty (polling disabled); http(s) base URLs, no query or credentials |
| `poll_interval` | `AUTOSRE_POLL_INTERVAL` | `1m` (at least `1s`) |
| `poll_timeout` | `AUTOSRE_POLL_TIMEOUT` | `10s` (at least `1s`, at most `poll_interval`) |
| `poll_receiver` | `AUTOSRE_POLL_RECEIVER` | empty (all receivers); regexp passed as the v2 API `receiver` filter |
| `incident_cooldown` | `AUTOSRE_INCIDENT_COOLDOWN` | `30m` (`0` never reopens; otherwise `1s` to `168h`) |
| `incident_interval` | `AUTOSRE_INCIDENT_INTERVAL` | `10s` (at least `1s`) |
| `github_app_id` | `AUTOSRE_GITHUB_APP_ID` | empty (GitHub provider off; with no provider the writer and API are off); the App's numeric ID or client ID |
| `github_installation_id` | `AUTOSRE_GITHUB_INSTALLATION_ID` | unset; required with `github_app_id` |
| `github_private_key_file` | `AUTOSRE_GITHUB_PRIVATE_KEY_FILE` | unset; path to the App's PEM key |
| - | `AUTOSRE_GITHUB_PRIVATE_KEY` | unset; the PEM key itself, env only; set exactly one of this and the file |
| `github_api_url` | `AUTOSRE_GITHUB_API_URL` | `https://api.github.com` |
| `github_timeout` | `AUTOSRE_GITHUB_TIMEOUT` | `10s` per request (`1s` to `1m`) |
| `issue_allowed_repos` | `AUTOSRE_ISSUE_ALLOWED_REPOS` (comma-separated `provider:path`; bare `owner/name` means `github`) | `{github: [IUCLabs/argocd-apps]}`; targets API callers may file to, keyed by provider. A file's map replaces the default. |
| `issue_private_repos` | `AUTOSRE_ISSUE_PRIVATE_REPOS` (same form) | empty; targets that accept `evidence` and skip the public scrub |
| `issue_api_labels` | `AUTOSRE_ISSUE_API_LABELS` (comma-separated) | empty; labels callers may ask for |
| `issue_label` | `AUTOSRE_ISSUE_LABEL` | `sre-incident` (1 to 50 characters, no newline or surrounding space); added to every issue on providers with labels |
| `issue_interval` | `AUTOSRE_ISSUE_INTERVAL` | `30s` (at least `1s`) |
| `issue_max_attempts` | `AUTOSRE_ISSUE_MAX_ATTEMPTS` | `20` (1 to 1000); tries per issue row before the writer fails it with stage `attempts`. Rate-limit waits and an unconfigured provider do not count. |
| - | `AUTOSRE_API_TOKEN` | unset (issue API disabled); env only, surrounding whitespace trimmed, at least 16 characters; separate from the webhook token |

Durations need a unit (`30s`); bare numbers and sub-second values are rejected.

### Upgrading from the alert issue writer

Issues are now filed only through the [Issue API](#issue-api), and these keys were removed. Because unknown keys are an error, a config file that still sets one stops autosre at startup; delete them (their `AUTOSRE_*` env vars are ignored).

| Removed key | Replacement |
| --- | --- |
| `issue_default_repo` | none; every API request names its `target`, and there is no fallback. List that repo in `issue_allowed_repos`. |
| `issue_repo_annotation` | the request's `target` field |
| `issue_summary_annotation` | the request's `title`, `problem`/`need` and other typed fields |
| `issue_opened_resolved` | none; alerts no longer open issues, so a caller decides per incident |
| `issue_allowed_repos` as a list (`[IUCLabs/argocd-apps]`) | a map keyed by provider: `{github: [IUCLabs/argocd-apps]}`. The env form is unchanged apart from accepting `provider:path`. |

The database comes from the environment only, via [golib `pg.DSNFromEnv`](https://github.com/IUCLabs/golib#pg) with prefix `AUTOSRE_`: `AUTOSRE_DATABASE_URL`, else `AUTOSRE_DBHOST`, `AUTOSRE_DBPORT`, `AUTOSRE_DBUSER`, `AUTOSRE_DBPASS`, `AUTOSRE_DBNAME`, `AUTOSRE_DBSSL`, falling back to the libpq `PG*` variables.

## Alert inbox

Alerts reach the `inbox` table two ways:

- **Webhook.** Point an Alertmanager `webhook_configs` entry at `/api/v1/alertmanager` with `http_config.authorization.credentials` set to the same token as `AUTOSRE_WEBHOOK_TOKEN`. The handler validates the payload, stores every alert in one transaction and only then returns 200. An alert containing a NUL character (`\u0000`), which Postgres cannot store, is skipped and counted while the rest of the batch is stored. A bad token is 401, an oversized body 413, an invalid payload 400 (Alertmanager does not retry 4xx), a database failure 503 (Alertmanager retries 5xx).
- **Poll.** Every `poll_interval`, `GET <url>/api/v2/alerts/groups?silenced=false&inhibited=false&muted=false` on each of `alertmanager_urls` repairs gaps from missed webhooks. The groups endpoint is used because `/api/v2/alerts` ignores `mute_time_intervals`/`active_time_intervals`; an alert in several groups is stored once, and malformed or unstorable alerts are skipped and counted. A store failure, including a write that exceeds `poll_timeout`, counts in `store_errors_total`, not `poll_errors_total`. List every Alertmanager replica: they gossip, but a replica can lag. A failing URL is logged and counted; the others still run. Every replica polls until leader election lands.

Each row is keyed on `(fingerprint, status, starts_at)`, with `starts_at` truncated to milliseconds because the v2 API renders times in milliseconds while the webhook sends nanoseconds. A repeat notification, the other Alertmanager replica, or a poll of the same firing episode updates `last_seen` and `seen_count`; the resolve of that episode is its own row; a refire after resolve has a new `starts_at` and so a new row. `source` records which path stored the row first, so `source = 'poll'` rows are alerts first seen by poll: ones the webhook missed, or ones still in `group_wait` when polled. `ends_at` is only set on resolved rows; a firing alert's `endsAt` is a provisional expiry. Batches are written in key order so concurrent webhook and poll transactions cannot deadlock.

| Metric | Labels |
| --- | --- |
| `autosre_inbox_alerts_received_total` | `source` |
| `autosre_inbox_alerts_stored_total` | `source` (new rows) |
| `autosre_inbox_alerts_duplicate_total` | `source` (existing rows) |
| `autosre_inbox_store_errors_total` | `source` |
| `autosre_inbox_alerts_skipped_total` | `source` (malformed or unstorable alerts dropped from an otherwise stored batch) |
| `autosre_inbox_webhook_rejected_total` | `reason` (`unauthorized`, `too_large`, `invalid`) |
| `autosre_inbox_webhook_duration_seconds` | `code` |
| `autosre_inbox_poll_errors_total` | `target` (index into `alertmanager_urls`) |
| `autosre_inbox_poll_last_success_timestamp_seconds` | `target` (0 until the first success, so a never-successful target is visible) |

## Incidents

Every replica runs an incident processor that, each `incident_interval`, claims up to 500 unprocessed inbox rows with `FOR UPDATE SKIP LOCKED` (so replicas split the backlog), folds them into the `incidents` table and stamps each row's `processed_at` and `incident_id` in the same transaction. A full batch is followed immediately by the next one.

- A partial unique index allows at most one `open` incident per fingerprint. Each fingerprint is handled under a transaction-scoped advisory lock, so two replicas cannot both open one, and under a savepoint, so one failing fingerprint is retried next pass without holding back the rest.
- Rows are replayed per fingerprint in alert time (`starts_at`, firing before resolved), not arrival order. An incident remembers the newest episode (`episode_starts_at`) it has seen, so a late firing for an already resolved episode, or a late resolve of an older episode, changes nothing.
- Firing with no incident opens one; firing while open attaches. A resolve closes the open incident with the alert's `endsAt` as `resolved_at`.
- A refire whose `startsAt` is before `resolved_at + incident_cooldown` reopens the same incident and bumps `reopen_count`; at or after that, a new incident opens. The cooldown is measured in alert time, so processing lag cannot split a flapping alert.
- A resolve with no incident to close (its firing was missed or has not been processed yet) records an incident that is already resolved.
- An event older than the latest incident's first alert, ignored because it belongs to an earlier incident, is marked processed with no `incident_id`.
- Fingerprints are locked in advisory-lock-key order (then fingerprint), so two replicas never take two colliding keys in opposite orders.
- Every new incident gets an opaque public `ref` (`inc-<16 hex>`) that issue API requests link to with `incident_ref`. Incidents queue no issues: a later triage gate decides which become code-repo issues.

| Metric | Labels |
| --- | --- |
| `autosre_incidents_open` | - (gauge: `state = 'open'` rows, read from the database after each pass) |
| `autosre_incidents_opened_total` | - (includes incidents recorded already resolved) |
| `autosre_incidents_reopened_total` | - |
| `autosre_incidents_resolved_total` | - (per replica and reset on restart, so use the gauge for the open count) |
| `autosre_incidents_processing_errors_total` | `stage` (`batch`: nothing committed; `fingerprint`: one fingerprint's rows left pending) |
| `autosre_incidents_inbox_rows_processed_total` | `outcome` (`ignored`, `attached`, `opened`, `reopened`, `resolved`, `opened_resolved`, `reopened_resolved`) |

## Issue API

`POST /api/v1/issues` with `Authorization: Bearer $AUTOSRE_API_TOKEN` and `Content-Type: application/json` queues an issue. autosre checks every field, scrubs text bound for a public target, renders the body from a fixed layout and creates the issue itself; callers never write to the provider. The body is at most 256 KiB, unknown fields are rejected, and every string is trimmed.

| Field | | Rules |
| --- | --- | --- |
| `kind` | required | `bug` or `feat`; the title is prefixed `bug: ` or `feat: ` |
| `target` | required | `"github:owner/repo"`, bare `"owner/repo"` (GitHub), or `{"provider": "github", "repo": "owner/repo"}`; must be in `issue_allowed_repos` with its provider configured. There is no fallback: anything else is a 400. |
| `title` | required | 1 to 120 characters, one line |
| `idempotency_key` | required | 1 to 128 of `A-Z a-z 0-9 . _ : -` |
| `problem`, `expected`, `actual` | required for `bug`, refused for `feat` | markdown, up to 4000 characters each |
| `reproduce` | required for `bug`, refused for `feat` | 1 to 20 items, each one line of up to 500 characters |
| `need` | required for `feat`, refused for `bug` | markdown, up to 4000 characters |
| `proposal` | required for `feat`, refused for `bug` | 1 to 20 items, each one line of up to 500 characters |
| `acceptance` | required | 1 to 20 items, each one line of up to 500 characters |
| `severity` | optional | `critical`, `high`, `medium` or `low` |
| `labels` | optional | up to 5, each from `issue_api_labels` (case-insensitive, sent in the configured spelling); only for providers with labels |
| `incident_ref` | optional | `inc-<16 hex>` or `iss-<16 hex>` of an existing incident or issue |
| `evidence` | optional, private targets only | 1 to 20 items of up to 2000 characters, multi-line; each is rendered in its own fenced block so markup and mentions stay inert |

The rendered body may be at most as long as the target's provider allows (`Capabilities().MaxBody`; 65536 characters for GitHub, 0 meaning no limit). A request whose fields fit but whose body does not is a 400 naming `evidence` (or `body` when there is none).

No field may hold control or invisible format characters, an HTML comment (`<!--`, `-->`) or the marker prefix, so a caller cannot forge another issue's marker. A target is private when it is listed in `issue_private_repos` or its provider is private as a whole. For other targets, the title and every `problem`, `expected`, `actual`, `need`, `reproduce`, `proposal` and `acceptance` value must pass the scrub, which fails closed on URLs (including `www.` and `hxxp`), email addresses, `@` mentions, IPv4 and IPv6 addresses (also with a stray `:` or zone beside them, as in `host:2001:db8::1`), issue and pull request references that GitHub would autolink (`#45`, `owner/repo#12`, `GH-7`), dotted names ending in a word (hostnames and FQDNs, and so file names such as `main.go` too; decimals, versions and `e.g.` pass), token-like strings (`ghp_`/`gho_`/`ghs_`/`ghu_`/`ghr_`, `github_pat_`, JWTs, AWS and Slack keys, PEM private keys, 32+ hex or 40+ base64 characters) and HTML tags. It folds zero-width characters, full-width `@ : / .` and defanged dots (`[.]`, `(dot)`) first.

| Response | When |
| --- | --- |
| `202` `{"ref", "state": "pending", "target", "provider", "repo"}` | queued |
| `200` the existing issue's status | same `idempotency_key` and the same request (after trimming, and with the target in canonical form) |
| `400` `{"error", "fields": [{"field", "message"}]}` | any field invalid, including an unknown `incident_ref`, a target that is unknown, unconfigured or not allowlisted, and `evidence` for a public target; every invalid field is listed |
| `401` | missing or wrong token |
| `409` | same `idempotency_key`, different request |
| `413`, `415` | body over 256 KiB; not `application/json` |
| `422` `{"error", "fields"}` | public target and a field failed the scrub; each field names the rule it broke, never the value |
| `503` | database unavailable |

`GET /api/v1/issues/{ref}` returns `{"ref", "state", "target", "provider", "repo", "external_id", "number"}`: `state` is `pending`, `created` or `failed`, and `external_id` is the provider's id (for GitHub the issue number, also in `number`). The body is never returned.

```sh
curl -sS -X POST https://autosre.example/api/v1/issues \
  -H "Authorization: Bearer $AUTOSRE_API_TOKEN" -H 'Content-Type: application/json' \
  -d '{
    "kind": "bug",
    "target": "github:IUCLabs/autosre",
    "title": "Writer retries a permanent error forever",
    "idempotency_key": "inc-3f6c2a1b0d9e8f7a:bug:1",
    "problem": "A request GitHub rejects as malformed is retried every hour.",
    "expected": "The row is marked failed.",
    "actual": "The row stays pending.",
    "reproduce": ["Queue an issue with a malformed body", "Run the writer twice"],
    "acceptance": ["A row that fails validation ends in state failed"],
    "severity": "medium",
    "incident_ref": "inc-3f6c2a1b0d9e8f7a"
  }'
# 202 {"ref":"iss-91c2...","state":"pending","target":"github:IUCLabs/autosre","provider":"github","repo":"IUCLabs/autosre"}
```

A bug body is the hidden marker, a header (`Severity`, `Related`, `Reference` lines), then `## Problem`, `## Expected`, `## Actual`, `## Reproduce` (numbered), `## Acceptance` (task list) and, for private targets, `## Evidence`. A feat has `## Need`, `## Proposal` (bullets) and `## Acceptance`. The request is stored in `issue_requests` with the rendered title and body and a SHA-256 of the canonical request; the issue row it queues is written by the shared writer below.

| Metric | Labels |
| --- | --- |
| `autosre_issue_api_requests_total` | `outcome` (`accepted`, `duplicate`, `conflict`, `invalid`, `rejected_sanitiser`, `unauthorized`, `error`) |

## Issues

With at least one provider configured (today: `github_app_id`), every replica runs an issue writer that, each `issue_interval`, turns up to 20 pending `issues` rows into provider issues. The GitHub provider mints an installation token from an RS256 JWT (`iat` 60s back, 9 minute life), narrowed to `issues: write`, and caches it until 5 minutes before it expires. Neither the key nor tokens are logged.

- **One writer path.** A writer claims one row at a time with `FOR UPDATE SKIP LOCKED` and a 5 minute lease (its provider calls are bounded to 2 minutes), and every later write is fenced by the lease token, so two replicas never work on one row. Each row carries its `provider`, `target` and, once written, `external_id`.
- **Crash recovery.** Every attempt after the first asks the provider for an issue created since the first attempt whose body holds the row's hidden marker `<!-- sre-incident:<ref> -->`, and adopts it instead of creating another. This covers a process dying between the create and the database write, and a create answered with a 5xx or a timeout, which is never retried blindly. GitHub lists the repo's issues newest first (all states, at most 10 pages, failing closed past that) because the search index lags new issues.
- **Retries.** A failed row backs off from 30s, doubling up to 1h. An error the provider marks permanent ends the row in `failed`. For GitHub that is an invalid repo, or a create answered 400, or 422 with a field validation body (`Validation Failed` with an `errors` list, including a `custom` "is too long" error on a field); a create 422 that may be its spam refusal, and every token or list 4xx, back off and retry. After `issue_max_attempts` tries the row ends in `failed` with stage `attempts`; that last claim still searches for the marker first, so an issue an earlier try created is adopted rather than orphaned. A row whose provider is no longer configured is retried without spending an attempt, so restoring the provider recovers it. A rate limit (GitHub: 429, or 403 with `Retry-After`, `x-ratelimit-remaining: 0` or a secondary-limit message) waits as the provider asks: inline up to 30s, otherwise as the row's next attempt. Until it lifts the provider sends nothing, and the writer claims none of that provider's rows while other providers carry on. GitHub creates go out at least 1s apart; token and list calls retry 5xx inline. Response bodies are never logged.
- **Labels.** Providers with labels get `issue_label` plus the request's labels.
- Storm limits (2.5) and leader election (2.6) are not here yet; every replica runs the writer, which the lease makes safe.

| Metric | Labels |
| --- | --- |
| `autosre_issues_created_total` | `provider` |
| `autosre_issues_recovered_total` | `provider` (adopted by marker instead of created) |
| `autosre_issues_failed_total` | `provider` (given up on after a permanent error or `issue_max_attempts`) |
| `autosre_issues_errors_total` | `stage` (`claim`, `token`, `search`, `create`, `record`, `provider`) |
| `autosre_issues_pending` | - (gauge, read from the database after each pass) |

Migration `0005` converted the `issues` table from one row per incident to this shape. Rows already created keep their GitHub number as `external_id`, alert rows still pending are marked `failed` with stage `retired`, each incident gets its existing `inc-` ref, incidents that never had an issue get a fresh `inc-<16 hex>`, and `incidents.ref` becomes `NOT NULL`. Every statement is guarded, so re-running `0005` is a no-op. The old `repo`, `number`, `fired` and `skip_reason` columns remain as history and are no longer written.

### Adding a provider

1. Implement `provider.Provider` (`internal/issue/provider`) in a package under `internal/issue/provider/<name>`: `Name`, `Capabilities` (labels; private if every target is private; `MaxBody`, the body cap in characters, 0 for none), `ValidTarget` (check and canonicalise a path), `Create`, `FindByMarker` (find an issue holding `provider.Marker(ref)` created since a time) and `BlockedFor`. Keep rate limiting and pacing inside the provider and return `*provider.Error` with `RetryAfter` for rate limits and `Permanent` for requests that cannot succeed.
2. Providers get the finished, sanitised markdown. They may convert it to their own format but must not add caller text to it or bypass the scrub.
3. Add its config and register it in `newProviders` in `cmd/autosre/main.go`; list its targets under its name in `issue_allowed_repos` (and `issue_private_repos`).
4. Test it against an `httptest` server like `provider/github`; `providertest.Fake` stands in for providers in writer and API tests.

## Schema

`migrations/NNNN_*.sql` are embedded and applied at startup under a Postgres advisory lock, so replicas can start together. Every `CREATE` must be `IF NOT EXISTS`-guarded.

## Release

`make patch|minor|major` on an up-to-date `main` creates the GitHub release and pushes the tag; the `release` workflow builds `ghcr.io/iuclabs/autosre:<tag>` with ko and moves `latest`.
