# autosre

Kubernetes operator that turns Alertmanager alerts and scheduled log/metric checks into deduplicated issues, human-approved plans and pull requests.

Today it is an HTTP server with probes and metrics that migrates its Postgres schema at startup and records Alertmanager alerts in an inbox, folds them into deduplicated incidents and writes one sanitised GitHub issue per incident.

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
| `github_app_id` | `AUTOSRE_GITHUB_APP_ID` | empty (issue writer disabled); the App's numeric ID or client ID |
| `github_installation_id` | `AUTOSRE_GITHUB_INSTALLATION_ID` | unset; required with `github_app_id` |
| `github_private_key_file` | `AUTOSRE_GITHUB_PRIVATE_KEY_FILE` | unset; path to the App's PEM key |
| - | `AUTOSRE_GITHUB_PRIVATE_KEY` | unset; the PEM key itself, env only; set exactly one of this and the file |
| `github_api_url` | `AUTOSRE_GITHUB_API_URL` | `https://api.github.com` |
| `github_timeout` | `AUTOSRE_GITHUB_TIMEOUT` | `10s` per request (`1s` to `1m`) |
| `issue_default_repo` | `AUTOSRE_ISSUE_DEFAULT_REPO` | `IUCLabs/argocd-apps`; always allowed |
| `issue_allowed_repos` | `AUTOSRE_ISSUE_ALLOWED_REPOS` (comma-separated) | `[IUCLabs/argocd-apps]`; `owner/name` repos a rule may route to |
| `issue_label` | `AUTOSRE_ISSUE_LABEL` | `sre-incident` (1 to 50 characters, no newline or surrounding space) |
| `issue_repo_annotation` | `AUTOSRE_ISSUE_REPO_ANNOTATION` | `sre_issue_repo` |
| `issue_summary_annotation` | `AUTOSRE_ISSUE_SUMMARY_ANNOTATION` | `sre_public_summary` |
| `issue_interval` | `AUTOSRE_ISSUE_INTERVAL` | `30s` (at least `1s`) |
| `issue_opened_resolved` | `AUTOSRE_ISSUE_OPENED_RESOLVED` | `false`; also write issues for incidents recorded from a resolve alone |

Durations need a unit (`30s`); bare numbers and sub-second values are rejected.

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
- While the issue writer is enabled, every new incident queues an `issues` row in the same transaction. Reopens queue nothing, but a reopen of a resolve-only incident marks its row as fired in the same transaction.

| Metric | Labels |
| --- | --- |
| `autosre_incidents_open` | - (gauge: `state = 'open'` rows, read from the database after each pass) |
| `autosre_incidents_opened_total` | - (includes incidents recorded already resolved) |
| `autosre_incidents_reopened_total` | - |
| `autosre_incidents_resolved_total` | - (per replica and reset on restart, so use the gauge for the open count) |
| `autosre_incidents_processing_errors_total` | `stage` (`batch`: nothing committed; `fingerprint`: one fingerprint's rows left pending) |
| `autosre_incidents_inbox_rows_processed_total` | `outcome` (`ignored`, `attached`, `opened`, `reopened`, `resolved`, `opened_resolved`, `reopened_resolved`) |

## Issues

With `github_app_id` set, every replica runs an issue writer that, each `issue_interval`, turns up to 20 queued `issues` rows into GitHub issues through the App installation. The installation token is minted from an RS256 JWT (`iat` 60s back, 9 minute life), narrowed to `issues: write`, and cached until 5 minutes before it expires. Neither the key nor tokens are logged.

- **One issue per incident.** `issues.incident_id` is the primary key, and the row is queued in the incident's own transaction. A writer claims one row at a time with `FOR UPDATE SKIP LOCKED` and a 5 minute lease (its GitHub calls are bounded to 2 minutes), and every later write is fenced by the lease token, so two replicas never work on one row.
- **Crash recovery.** Every attempt after the first lists the target repo's issues created since the first attempt (newest first, all states, at most 10 pages, failing closed past that) and adopts one whose body holds the row's hidden marker instead of creating another. This covers a process dying between the create and the database write, and a create answered with a 5xx or a timeout, which is never retried blindly. The list endpoint is used because the search index lags new issues.
- **Routing.** The rule annotation `issue_repo_annotation` names `owner/name`. A missing, malformed or non-allowlisted value falls back to `issue_default_repo` and is counted. The repo is pinned at the first attempt, so a later annotation change cannot send the recovery search elsewhere.
- **Template only.** The title is `Alert: <alertname>` and the body holds the alert name, the severity, the opaque reference `inc-<16 hex>`, and a fixed sentence. An alert name that is not an identifier is replaced, and a severity outside `critical`, `error`, `warning`, `info` and `none` shows as `unspecified`. The `issue_summary_annotation` is included only if it is plain prose under 500 characters with no label value, dotted token (hostname, IP, URL), letter-and-digit token, `/`, `@`, `#`, markup or link; otherwise it is dropped and counted. No other label or annotation value is read. The body starts with `<!-- sre-incident:<ref> -->`, and the issue gets the fixed `issue_label`.
- **Reopens** add no second issue or comment, which would let a flapping alert spam it; the reopen count stays in the database.
- **Resolve-only incidents** (`opened_resolved`, where a resolve arrived with no firing seen) are marked `skipped` unless `issue_opened_resolved` is true. If one refires inside the cooldown, the reopen marks its row fired and pending again (even if already skipped), so it gets an issue like any firing incident.
- **Retries.** A failed row backs off from 30s, doubling up to 1h. A rate limit (429, or 403 with `Retry-After`, `x-ratelimit-remaining: 0` or a secondary-limit message) waits as GitHub asks: inline up to 30s, otherwise as the row's next attempt. Until it lifts, the client sends no request (token, list or create) and the writer ends its pass. Creates go out at least 1s apart. Token and list calls retry 5xx inline. Other 4xx responses are not retried inline. Response bodies are never logged.
- Storm limits (2.5) and leader election (2.6) are not here yet; every replica runs the writer, which the lease makes safe.

| Metric | Labels |
| --- | --- |
| `autosre_issues_created_total` | - |
| `autosre_issues_recovered_total` | - (adopted by marker instead of created) |
| `autosre_issues_errors_total` | `stage` (`claim`, `token`, `search`, `create`, `record`) |
| `autosre_issues_skipped_total` | `reason` (`opened_resolved`) |
| `autosre_issues_repo_fallback_total` | `reason` (`missing`, `invalid`, `not_allowed`) |
| `autosre_issues_summary_dropped_total` | - |
| `autosre_issues_pending` | - (gauge, read from the database after each pass) |

## Schema

`migrations/NNNN_*.sql` are embedded and applied at startup under a Postgres advisory lock, so replicas can start together. Every `CREATE` must be `IF NOT EXISTS`-guarded.

## Release

`make patch|minor|major` on an up-to-date `main` creates the GitHub release and pushes the tag; the `release` workflow builds `ghcr.io/iuclabs/autosre:<tag>` with ko and moves `latest`.
