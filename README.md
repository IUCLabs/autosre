# autosre

Kubernetes operator that turns Alertmanager alerts and scheduled log/metric checks into deduplicated issues, human-approved plans and pull requests.

Today it is an HTTP server with probes and metrics that migrates its Postgres schema at startup and records Alertmanager alerts in an inbox, then folds them into deduplicated incidents. The issue writer follows.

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

| Metric | Labels |
| --- | --- |
| `autosre_incidents_opened_total` | - (includes incidents recorded already resolved) |
| `autosre_incidents_reopened_total` | - |
| `autosre_incidents_resolved_total` | - (`opened + reopened - resolved` is the open count) |
| `autosre_incidents_processing_errors_total` | `stage` (`batch`: nothing committed; `fingerprint`: one fingerprint's rows left pending) |
| `autosre_incidents_inbox_rows_processed_total` | `outcome` (`ignored`, `attached`, `opened`, `reopened`, `resolved`, `opened_resolved`, `reopened_resolved`) |

## Schema

`migrations/NNNN_*.sql` are embedded and applied at startup under a Postgres advisory lock, so replicas can start together. Every `CREATE` must be `IF NOT EXISTS`-guarded.

## Release

`make patch|minor|major` on an up-to-date `main` creates the GitHub release and pushes the tag; the `release` workflow builds `ghcr.io/iuclabs/autosre:<tag>` with ko and moves `latest`.
