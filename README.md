<p align="center"><img src="docs/assets/autosre-banner.svg" alt="autosre — Alerts in, incidents out. Humans decide." width="720"></p>

# autosre

Kubernetes operator that turns Alertmanager alerts and scheduled log/metric checks into deduplicated issues, human-approved plans and pull requests.

Today it is an HTTP server with probes and metrics that migrates its Postgres schema at startup, records Alertmanager alerts in an inbox and folds them into deduplicated incidents. It also serves a typed issue API: callers send structured fields, and autosre validates, sanitises, renders and files the issue through a pluggable provider (GitHub today). Incidents do not raise issues by themselves; the API is the only producer. Each incident carries a triage state that API callers move through a fixed table checked against their actor class, and every move is audited. An issue poller follows the issues autosre filed, marks an incident `fixed` once all of them are closed and `closed` once its alert has then stayed resolved.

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
| `GET /metrics` | Prometheus metrics, including `autosre_build_info` and [`autosre_leader`](#leader-election). |
| `POST /api/v1/alertmanager` | Alertmanager webhook intake (payload version 4); only mounted when `AUTOSRE_WEBHOOK_TOKEN` is set. |
| `POST /api/v1/issues` | Queue an issue ([Issue API](#issue-api)); only mounted when a provider is configured and an [API token](#api-actors) is set. |
| `GET /api/v1/issues/{ref}` | Read an issue's state back. |
| `GET /api/v1/issues` | List issues ([Issue list](#issue-list)). |
| `GET /api/v1/incidents` | List and search incidents ([Triage API](#triage-api)); mounted when an API token is set. |
| `GET /api/v1/incidents/{ref}` | One incident with its timeline, links, issues and suggested issue target ([Incident detail](#incident-detail)). |
| `POST /api/v1/incidents/{ref}/triage` | Move an incident to a triage state. |
| `POST /api/v1/incidents/{ref}/runs` | Start an investigation run or report its status ([Investigation API](#investigation-api)). |
| `POST /api/v1/incidents/{ref}/findings` | Add a finding to an incident, under a run or not. |
| `POST /api/v1/incidents/{ref}/recommendations` | Record a run's one triage recommendation; it never moves the incident. |
| `POST /api/v1/incidents/{ref}/runs/{run_id}/transcript` | Store the text of one of a run's LLM sessions ([Run transcripts](#run-transcripts)). |
| `GET /api/v1/incidents/{ref}/runs/{run_id}/transcript` | Read a run's stored sessions back; people only. |
| `GET /api/v1/agent/queue` | The agent queue: incidents waiting for an automatic run, open runs and recent ones ([Agent queue API](#agent-queue-api)); `404` while investigation Jobs are off. |
| `POST /api/v1/agent/queue/moves` | Move an incident in the agent queue, or return it to the automatic order; human approvers only. |

On SIGTERM the server fails readiness but keeps serving for `shutdown_delay`, so probes see the 503 and the Service drops the pod before the listener closes; it then drains in-flight requests for up to `shutdown_timeout`. A second SIGTERM or SIGINT exits immediately. Set the pod's `terminationGracePeriodSeconds` above `shutdown_delay` + `shutdown_timeout`.

The image's entrypoint is the `autosre` binary with no default command (it prints usage and exits 2), matching the ko-built release image; the Deployment must pass `args: ["serve"]` (or `["wiki"]` for the [wiki](#wiki)), and an investigation Job `args: ["agent", "investigate"]` ([Investigation jobs](#investigation-jobs)).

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
| `incident_cooldown` | `AUTOSRE_INCIDENT_COOLDOWN` | `1h` (`0`, or `1s` to `168h`); how long a `fixed` incident must stay both `fixed` and resolved before the [issue poller](#issue-poller) closes it, timed from the later of the resolve and the move to `fixed`; `0` closes it at the next pass after both |
| `incident_interval` | `AUTOSRE_INCIDENT_INTERVAL` | `10s` (at least `1s`) |
| `storm_window` | `AUTOSRE_STORM_WINDOW` | `10m` (`1m` to `24h`); see [Storm limits](#storm-limits) |
| `storm_rule_limit` | `AUTOSRE_STORM_RULE_LIMIT` | `5` (1 to `storm_global_limit`); new incidents per `alertname` in any `storm_window` |
| `storm_global_limit` | `AUTOSRE_STORM_GLOBAL_LIMIT` | `20` (1 to 10000); new incidents overall in any `storm_window` |
| `group_enabled` | `AUTOSRE_GROUP_ENABLED` | `false`; turns on [incident grouping](#incident-grouping) (not wired up yet) |
| `group_ignore_labels` | `AUTOSRE_GROUP_IGNORE_LABELS` (comma-separated) | `instance, host, hostname, node, pod, container, endpoint`; label names left out of the default group key; never `alertname` |
| `group_rules` | `AUTOSRE_GROUP_RULES` (JSON object) | empty; exact `alertname` (no surrounding whitespace) to a rule with exactly one of `by: [labels]`, `ignore: [labels]` (added to `group_ignore_labels`) or `disabled: true` |
| `group_join_window` | `AUTOSRE_GROUP_JOIN_WINDOW` | `24h` (`1m` to `168h`); how long a group takes new incidents |
| `group_max_size` | `AUTOSRE_GROUP_MAX_SIZE` | `100` (2 to 10000); most incidents in one group |
| `group_settle` | `AUTOSRE_GROUP_SETTLE` | `2m` (`1s` to `1h`, less than `group_join_window`); wait after a group opens so its first members land together |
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
| `issue_poll_interval` | `AUTOSRE_ISSUE_POLL_INTERVAL` | `5m` (at least `2m`); how often the [issue poller](#issue-poller) runs |
| `issue_max_attempts` | `AUTOSRE_ISSUE_MAX_ATTEMPTS` | `20` (1 to 1000); tries per issue row before the writer fails it with stage `attempts`. Rate-limit waits and an unconfigured provider do not count. |
| `issue_breaker_failures` | `AUTOSRE_ISSUE_BREAKER_FAILURES` | `5` (1 to 100); provider failures in a row that open its circuit |
| `issue_breaker_cooldown` | `AUTOSRE_ISSUE_BREAKER_COOLDOWN` | `5m` (`1s` to `1h`); how long an open circuit sends nothing before one probe |
| `api_actors` | `AUTOSRE_API_ACTORS` (`name:class[:approver],...`) | empty; API callers, see [API actors](#api-actors) |
| - | `AUTOSRE_API_TOKEN_<NAME>` | each `api_actors` entry's token (name upper-cased, `-` as `_`); env only, required, at least 16 characters, unique |
| - | `AUTOSRE_API_TOKEN` | unset; legacy token held by the `llm` actor `api`; env only, surrounding whitespace trimmed, at least 16 characters; separate from the webhook token |
| `oidc_issuer_url` | `AUTOSRE_OIDC_ISSUER_URL` | unset; https OIDC issuer whose ID tokens [delegates](#delegates) forward, e.g. `https://identity.unkin.net/application/o/autosre/`. Unset disables user tokens; a `delegate` actor then fails startup, as does any other `oidc_*` key. |
| `oidc_audience` | `AUTOSRE_OIDC_AUDIENCE` | required with an issuer; the `aud` the token must carry (the client ID, e.g. `autosre`) |
| `oidc_groups_claim` | `AUTOSRE_OIDC_GROUPS_CLAIM` | `ak_groups`; claim holding the user's groups as a list of strings |
| `oidc_user_group` | `AUTOSRE_OIDC_USER_GROUP` | required with an issuer; group a user must be in to act through a delegate, e.g. `akP-autosre-user` |
| `oidc_approver_group` | `AUTOSRE_OIDC_APPROVER_GROUP` | unset; group that makes the user an approver, e.g. `akP-autosre-approver`. Unset: no delegated user approves. |
| `oidc_ca_file` | `AUTOSRE_OIDC_CA_FILE` | unset; PEM CA added to the system pool for the issuer's TLS; must exist at startup |
| `wiki_api_url` | `AUTOSRE_WIKI_API_URL` | unset; `autosre wiki` only, required there: http(s) base URL of the autosre API, no query, fragment or credentials |
| `wiki_api_token_file` | `AUTOSRE_WIKI_API_TOKEN_FILE` | unset; `autosre wiki` only, required there: file holding the wiki's `delegate` token (read once at startup, trimmed, at least 16 characters, never logged) |
| `wiki_api_timeout` | `AUTOSRE_WIKI_API_TIMEOUT` | `10s` (`1s` to `1m`); bound on each call the wiki makes to the API |
| `wiki_csrf_key_file` | `AUTOSRE_WIKI_CSRF_KEY_FILE` | unset; `autosre wiki` only, required there: file holding the key the wiki signs its [form tokens](#wiki) with (read once at startup, trimmed, at least 32 characters with no whitespace, never logged; the same on every replica, e.g. `openssl rand -hex 32`) |
| `llm_command` | `AUTOSRE_LLM_COMMAND` (JSON array, e.g. `["claude","-p","--output-format","json"]`) | `[claude, -p, --output-format, json]`; argv of the headless Claude Code run used for [LLM calls](#llm-calls), 1 to 32 arguments of at most 4096 bytes. It is an allowlist: any wrapper prefix ending at the first argument named `claude` (by base name; a bare name or an absolute path such as `/usr/bin/claude`, since a relative path cannot resolve from the empty working directory, and the same holds for the first argument), then only `-p`/`--print` and `--output-format json` (each exactly once, required) and optionally `--append-system-prompt <text>` and `--fallback-model <model>` (each at most once; values as the next argument or `--flag=value`). Any other flag or positional argument after `claude`, a value flag with no value, or an empty argument other than an `--append-system-prompt` value is rejected, both at startup and by the runner before it executes anything. The runner appends its own hardening and per-call flags (see [LLM calls](#llm-calls)); `--model`, `--max-turns`, `--max-budget-usd` and `--json-schema` come from the keys below. In a pod, wrap it as `[ccproxy, key, exec, --, claude, ...]` so ccproxy supplies the credentials. |
| `llm_model` | `AUTOSRE_LLM_MODEL` | empty (Claude Code's default; a blank env value is ignored); passed as `--model`, an alias such as `sonnet` or a full model name |
| `llm_timeout` | `AUTOSRE_LLM_TIMEOUT` | `5m` (`10s` to `1h`); per call, after which the command's whole process group is killed |
| `llm_max_turns` | `AUTOSRE_LLM_MAX_TURNS` | `0` (0 to 100); 0 sets no turn cap and omits `--max-turns`, so only `llm_timeout` and `agent_timeout` bound a run; a positive value is passed as `--max-turns`, and a result reporting more turns is rejected |
| `llm_max_budget_usd` | `AUTOSRE_LLM_MAX_BUDGET_USD` | `0` (0 to 100); 0 sets no cost cap and omits `--max-budget-usd`; a positive value is passed as `--max-budget-usd`, and a result reporting a higher `total_cost_usd` is rejected |
| `llm_tools` | `AUTOSRE_LLM_TOOLS` | `default` (Claude Code's built-in tools); passed as `--tools`: `default`, or built-in tool names separated by single commas (each starting with a letter; letters, digits and `_` only; at most 512 bytes in all; surrounding whitespace is trimmed). An empty value, in the file or as a set-but-empty env variable, runs the model with no tools. See [LLM calls](#llm-calls). |
| `leader_election` | `AUTOSRE_LEADER_ELECTION` | `auto` (`auto`: a Lease when running in a cluster, off otherwise; `enabled`: a Lease, startup fails outside a cluster; `disabled`: this process is always leader, for local single-instance runs) |
| `leader_election_lease` | `AUTOSRE_LEADER_ELECTION_LEASE` | `autosre`; the `coordination.k8s.io` Lease name (DNS subdomain) |
| `leader_election_namespace` | `AUTOSRE_LEADER_ELECTION_NAMESPACE` | empty (the pod's service account namespace) |
| - | `AUTOSRE_POD_NAME` | unset (the hostname, which Kubernetes sets to the pod name); the Lease holder identity, env only, set from the downward API `metadata.name` |
| `agent_image` | `AUTOSRE_AGENT_IMAGE` | unset (off); enables [investigation Jobs](#investigation-jobs) on the leader, and then every `agent_*`/`ccproxy_*` key without a default is required |
| `agent_interval` | `AUTOSRE_AGENT_INTERVAL` | `30s`; how often the leader reconciles runs and Jobs |
| `agent_max_concurrent` | `AUTOSRE_AGENT_MAX_CONCURRENT` | `3` (1 to 50); open runs of `agent_actor` at once |
| `agent_timeout` | `AUTOSRE_AGENT_TIMEOUT` | `15m` (`1m` to `6h`, longer than `llm_timeout`); the Job's `activeDeadlineSeconds` |
| `agent_max_incident_age` | `AUTOSRE_AGENT_MAX_INCIDENT_AGE` | `24h`; older incidents are never picked, so enabling Jobs does not work through a backlog |
| `agent_actor` | `AUTOSRE_AGENT_ACTOR` | `autosre-agent`; the llm [API actor](#api-actors) (or `api`) whose token the agent holds and who owns its runs |
| `agent_service_account` | `AUTOSRE_AGENT_SERVICE_ACCOUNT` | `autosre-agent`; the Job pod's service account, which ccproxy logs in to Vault with |
| `agent_api_url` | `AUTOSRE_AGENT_API_URL` | unset; the autosre API base URL the agent calls |
| `agent_token_secret` | `AUTOSRE_AGENT_TOKEN_SECRET` | unset; Secret in the pod's namespace whose `token` key is `agent_actor`'s API token |
| `agent_cpu_request`, `agent_memory_request`, `agent_cpu_limit`, `agent_memory_limit` | `AUTOSRE_AGENT_CPU_REQUEST`, ... | `250m`, `512Mi`, `1`, `1Gi`; the agent container's resources |
| `agent_persona_url` | `AUTOSRE_AGENT_PERSONA_URL` | unset (no persona); an http(s) URL whose text is appended to the agent's system prompt, see [investigation Jobs](#investigation-jobs) |
| `agent_kube_vault_path` | `AUTOSRE_AGENT_KUBE_VAULT_PATH` | unset (no cluster access); a Vault kubernetes secrets engine creds path, e.g. `kubernetes/creds/readonly`, the agent mints its kubectl token from, see [cluster access](#cluster-access) |
| `agent_kube_namespace` | `AUTOSRE_AGENT_KUBE_NAMESPACE` | unset (the Job's namespace); the `kubernetes_namespace` the token is minted in |
| `agent_kube_cluster_wide` | `AUTOSRE_AGENT_KUBE_CLUSTER_WIDE` | `true`; ask the secrets engine for a ClusterRoleBinding (`cluster_role_binding`) so the token works in every namespace; `false` binds it in `agent_kube_namespace` only |
| `agent_kube_server` | `AUTOSRE_AGENT_KUBE_SERVER` | `https://kubernetes.default.svc`; the API server URL written into the kubeconfig (https; checked only when `agent_kube_vault_path` is set) |
| `agent_context` | `AUTOSRE_AGENT_CONTEXT` | unset; operator-written site context (UTF-8, no NUL, at most 8 KiB) added to every investigation prompt under "Site context", before the incident data. It is trusted: put in it what the model should know about the estate (where metrics, logs and runbooks are, which CLIs to use) |
| `ccproxy_image` | `AUTOSRE_CCPROXY_IMAGE` | unset; the init container image that runs `ccproxy key install /ccproxy` |
| `ccproxy_url`, `ccproxy_role` | `AUTOSRE_CCPROXY_URL`, `AUTOSRE_CCPROXY_ROLE` | unset; the agent's `CCPROXY_URL` and `CCPROXY_ROLE` |
| `ccproxy_vault_addr` | `AUTOSRE_CCPROXY_VAULT_ADDR` | unset; the agent's `VAULT_ADDR` (https) |
| `ccproxy_vault_k8s_mount`, `ccproxy_vault_k8s_role`, `ccproxy_oidc_role` | `AUTOSRE_CCPROXY_VAULT_K8S_MOUNT`, `AUTOSRE_CCPROXY_VAULT_K8S_ROLE`, `AUTOSRE_CCPROXY_OIDC_ROLE` | `kubernetes`, `autosre-agent`, `ccproxy`; the agent's `VAULT_K8S_MOUNT`, `VAULT_K8S_ROLE` and `CCPROXY_OIDC_ROLE` |

Durations need a unit (`30s`); bare numbers and sub-second values are rejected.

### LLM calls

`internal/llm` asks the model questions with a headless Claude Code run, reached only through [ccproxy](https://github.com/IUCLabs/ccproxy): `ccproxy key exec --` sets the credentials in the command's environment, so autosre never holds a key. `serve` does not call it; [`autosre agent investigate`](#investigation-jobs) does. Each call:

- runs `llm_command` plus `--model`, `--max-turns` and `--max-budget-usd` (each only when its setting is positive) and `--json-schema`, with the prompt on stdin only (never in argv), and drops every `AUTOSRE_*` variable from the command's environment (also when a caller passes its own environment); and `autosre agent` also makes its own process non-dumpable (`PR_SET_DUMPABLE` 0, Linux), so a model shell running as the same user cannot read its token from `/proc/<pid>/environ` or its memory; refuses an `llm_model` that is not an alias or model name before building any arguments;
- with `llm_tools` set (the default), adds `--tools <llm_tools> --strict-mcp-config --setting-sources "" --permission-mode bypassPermissions --no-session-persistence` and sets `IS_SANDBOX=1` in the command's environment (set for runs as root, where Claude Code may refuse `bypassPermissions`), so the model can run commands and read files without stopping for an approval nobody can give. The model then has whatever the pod's environment gives it: mounted credentials, such as the projected Vault token ccproxy logs in with, stay readable by the model, so scope each one by policy to what the model may do. No MCP servers and no user, project or local settings, hooks or `CLAUDE.md` load;
- with `llm_tools` empty, adds `--tools "" --strict-mcp-config --setting-sources "" --permission-mode dontAsk --no-session-persistence` instead, so the model has no built-in tools or MCP servers to read files such as the mounted secrets with. Confirm on the first in-pod run that `--json-schema` still fills `structured_output` with no tools; if not, the `result`-text fallback below applies;
- either way runs the command in a fresh empty temporary directory that is removed afterwards;
- kills the command's process group at `llm_timeout`, and again once the command exits so nothing it backgrounded keeps running, and refuses more than 4 MiB of stdout;
- reads the `--output-format json` result and fails on a non-`success` subtype, `is_error`, a negative `total_cost_usd`, a `total_cost_usd` above a positive `llm_max_budget_usd` or a `num_turns` above a positive `llm_max_turns`;
- takes the answer from `structured_output`, or else from `result` only when the whole trimmed text is exactly one JSON object, or exactly one ` ``` ` or ` ```json ` fence whose body is exactly one JSON object and nothing else (an object inside prose, several objects or fences, an array, or trailing text is an error, so an object quoted from the evidence never becomes the answer), and validates it against the caller's schema, rejecting duplicate keys. The validator supports `type`, `properties`, `required`, `additionalProperties`, `items`, `enum`, `const`, `minLength`, `maxLength`, `pattern`, `minimum`, `maximum`, `minItems` and `maxItems`; any other keyword fails the schema, and an object schema (`type` `object`, or `properties` declared) without `additionalProperties` rejects extra properties; an untyped `{}` accepts any value.

### Investigation jobs

`autosre agent investigate` is what a short-lived Kubernetes Job runs to investigate one incident. It reads the incident from the API, asks the model (it gets the incident's labels, annotations, links, recent events and earlier findings and recommendations, marked as untrusted data; with `llm_tools` set it is told which tools it has (a shell only when `llm_tools` is `default` or names `Bash`) and to investigate with them, querying metrics, logs, alerts and the cluster with the CLIs available in its environment, installing a missing CLI only under `$HOME` (`/tmp`, the only writable location), keeping output bounded, never printing secrets, changing nothing and citing the commands behind each finding; with `llm_tools` empty it is told it is read-only and works from that data alone), and writes the answer back through the [Investigation API](#investigation-api) under the run it was started for: the run moves to `running`, each finding is posted (at most 20 per run; credentials in finding text and the rationale are redacted and then the text is clipped to the API's limits; evidence the API would refuse, or whose ref holds a credential, is dropped), then the run's one recommendation, then `succeeded`. After the model call, whether it answered, failed, timed out or gave an answer it could not use, it saves the session (prompt, output, structured output, error, model, cost, turns, durations and tokens) as a [run transcript](#run-transcripts) under the run's first free `seq`, cutting text to the caps with a `[autosre: truncated …]` marker and setting `truncated`; it sends no environment or tokens, and a failed upload is logged as a warning and never changes the run's outcome. On any failure it moves the run to `failed` with the error, best effort, also after SIGTERM, and exits non-zero. A run that already `succeeded` exits 0 without writing; one that already `failed` exits non-zero without writing.

| Flag | Env | Meaning |
| --- | --- | --- |
| `--run-id` | `AUTOSRE_RUN_ID` | the run to write under; normally created `queued` by the caller for the same `llm` actor |
| `--incident` | `AUTOSRE_INCIDENT_REF` | the incident's `inc-` ref |
| `--api-url` | `AUTOSRE_API_URL` | the autosre API base URL |
| - | `AUTOSRE_TOKEN` | the `llm` actor's API token; env only, stripped from the model's environment, and the agent process is made non-dumpable so the model cannot read it from `/proc` |
| `--config` | `AUTOSRE_CONFIG` | optional; the agent's own file, holding only `llm_*` (and `log_*`) keys; their `AUTOSRE_LLM_*` / `AUTOSRE_LOG_*` overrides apply as above. Do not mount serve's config: the whole file is validated, so its `api_actors` would need every `AUTOSRE_API_TOKEN_<NAME>` in the pod |

The command needs no config file: the env above plus any `AUTOSRE_LLM_*` overrides are enough.

The command needs a writable `HOME` and temporary directory (for a read-only root filesystem, mount an `emptyDir` at `/tmp` and set `HOME=/tmp`). With ccproxy copied into the pod, set `AUTOSRE_LLM_COMMAND` as a JSON array, e.g. `["/ccproxy/ccproxy","key","exec","--","claude","-p","--output-format","json"]`.

### Investigation Jobs

With `agent_image` set, the leader runs each investigation as a Kubernetes Job in its own namespace; runs stay in Postgres. Every `agent_interval` it:

- creates the Job of a queued automatic run that has none (a create that failed or never happened), until the run is `max(4 × agent_interval, 2m)` old. A queued run whose Job name would pass 63 characters is failed at once;
- fails, as `autosre`, each open automatic run whose Job is gone (or, for a queued run past that window, was never created), failed, completed without closing the run, or older than `agent_timeout` plus two minutes from the Job's creation, and deletes a still-running Job whose run is closed once it has run on for `max(2 × agent_interval, 1m)`; a finished Job is left to its TTL. Jobs are matched to runs by both labels, `autosre/incident` and `autosre/run-id`;
- picks incidents in triage state `new` whose alert is firing, created within `agent_max_incident_age` and with no run other than automatic ones whose Job was never created, newest first, up to `agent_max_concurrent` minus the open runs. So an incident whose Job could never be created is retried, up to 3 runs in all; a run that started (its Job was created or found, or the agent moved it) and failed is not retried;
- queues an automatic run as `autosre` on behalf of `agent_actor` (only the system may do this, only for an llm actor and only as `queued`; the run belongs to the llm, which moves it), then creates Job `autosre-<run id>` and records the run as started. A failed create leaves the run queued and starts nothing more until the next pass; queueing refuses an incident that got a run meanwhile.

The incidents that third step may pick form the agent queue. By default it is newest first; a human approver can move an incident, which pins it and whatever is above its new place when the move is written (which can include an incident that arrived after the approver's read), so pinned incidents are picked first in that order and the rest follow newest first. A move names the queue version it was made against and is refused if the order changed since, or if either incident left the queue; returning an incident to the automatic order drops only its pin. Each move is recorded as a `queue` event on the incident, and queueing a run drops the incident's pin.

Only automatic runs get Jobs: a run `agent_actor` posts through the API with its own token is never adopted, and it counts as the incident's run. While the last Job create failed, no new incident is queued; queued runs are retried, and once none is left the leader dry-runs a create each pass until one succeeds. `autosre_agent_jobs_created_total` counts only Jobs the controller created, not ones it found already there.

The Job has `backoffLimit: 0`, `activeDeadlineSeconds` from `agent_timeout`, `ttlSecondsAfterFinished: 3600`, labels `autosre/run-id` and `autosre/incident`, a non-root read-only pod with all capabilities dropped and `RuntimeDefault` seccomp, no automounted API-server token, and emptyDirs at `/tmp` (`HOME`) and `/ccproxy`. The agent container also mounts a projected service-account token with audience `vault` (1h, refreshed by the kubelet) at `/var/run/secrets/vault/token`, which ccproxy logs in to Vault with. Its init container copies ccproxy into `/ccproxy`; the agent runs `autosre agent investigate` with `AUTOSRE_RUN_ID`, `AUTOSRE_INCIDENT_REF`, `AUTOSRE_API_URL`, `AUTOSRE_TOKEN` (from the Secret), `AUTOSRE_LLM_COMMAND=["/ccproxy/ccproxy","key","exec","--","claude","-p","--output-format","json"]` and the `llm_*` settings (`AUTOSRE_LLM_TOOLS` is always set, empty when tools are off).

With `agent_persona_url` set, the Job also gets `AUTOSRE_AGENT_PERSONA_URL`, and the agent fetches it with a plain GET (30s timeout) once the run is running, before asking the model. The body must be a 200 of non-empty UTF-8 text without NUL bytes and at most 64 KiB; it is written under `/tmp` and passed to Claude Code as `--append-system-prompt-file`, so it adds to the system prompt but does not replace the investigation rules, the incident prompt or the answer schema. A failed fetch fails the run. autosre sends no credentials: the deployer must make the URL reachable from the Job pod (for example through an internal proxy or artifact cache).

With `agent_context` set, the Job also gets `AUTOSRE_AGENT_CONTEXT`, and the text is added to the prompt as is (only the incident data markers are rewritten).

#### Cluster access

With `agent_kube_vault_path` set, the Job also mounts the `kube-root-ca.crt` ConfigMap's `ca.crt` at `/var/run/secrets/kube-ca/ca.crt` and gets `AUTOSRE_AGENT_KUBE_VAULT_PATH`, `AUTOSRE_AGENT_KUBE_NAMESPACE`, `AUTOSRE_AGENT_KUBE_SERVER` and `AUTOSRE_AGENT_KUBE_CLUSTER_WIDE`. Before the model starts, the agent logs in to Vault (`POST /v1/auth/$VAULT_K8S_MOUNT/login` with role `$VAULT_K8S_ROLE` and the projected Vault token), calls `POST /v1/<agent_kube_vault_path>` with `kubernetes_namespace`, `cluster_role_binding: true` when `agent_kube_cluster_wide` is on, and a `ttl` of the Vault token's lifetime but at least 600s (the shortest token Kubernetes issues; Vault caps it to the Vault token), and writes `$HOME/.kube/config` (0600) with the server, the CA file and the minted `service_account_token`, then sets `KUBECONFIG` for the model. The prompt says kubectl is configured, for the whole cluster or for the one namespace (for a model with a shell). Since the credential's lease ends with the Vault token, the agent logs in and mints again at 70% of the shorter of the two lifetimes, retrying every 30s on failure, and replaces the kubeconfig atomically; it revokes nothing, leases expire. If the first mint fails the run goes on without cluster access, and the prompt tells the model why. The Vault kubernetes auth role (`ccproxy_vault_k8s_role`) needs a policy allowing `update` on the creds path; make the secrets engine role's `kubernetes_role_type` `ClusterRole`. With `agent_kube_cluster_wide` (the default) autosre asks for a ClusterRoleBinding, so the token works cluster-wide; otherwise Vault creates a RoleBinding in `agent_kube_namespace` and the token works there only. What the token may do is whatever that role grants.

autosre's service account needs `batch/jobs` list, create (also used for the dry-run) and delete in its namespace.

### Upgrading from the alert issue writer

Issues are now filed only through the [Issue API](#issue-api), and these keys were removed. Because unknown keys are an error, a config file that still sets one stops autosre at startup; delete them (their `AUTOSRE_*` env vars are ignored).

| Removed key | Replacement |
| --- | --- |
| `issue_default_repo` | none; every API request names its `target`, and there is no fallback. List that repo in `issue_allowed_repos`. |
| `issue_repo_annotation` | the request's `target` field |
| `issue_summary_annotation` | the request's `title`, `problem`/`need` and other typed fields |
| `issue_opened_resolved` | none; alerts no longer open issues, so a caller decides per incident |
| `issue_allowed_repos` as a list (`[IUCLabs/argocd-apps]`) | a map keyed by provider: `{github: [IUCLabs/argocd-apps]}`. The env form is unchanged apart from accepting `provider:path`. |

### API actors

Every API token belongs to an actor with a name and a class, which the triage rules and the `incident_events` audit trail use:

```yaml
api_actors:
  - name: ben
    class: human
    approver: true      # may set will_fix and wont_fix, and reopen wont_fix
  - name: investigator
    class: llm
```

with `AUTOSRE_API_TOKEN_BEN` and `AUTOSRE_API_TOKEN_INVESTIGATOR` in the environment. Classes are `human`, `llm` and `delegate`; `approver` is only valid on a `human`. Names are 1 to 32 of `a-z 0-9 -`; `api` and `autosre` are reserved. With no token at all, neither API is mounted.

### Delegates

A `delegate` is a service acting for people, such as the wiki: it calls with its own token in `Authorization: Bearer <token>` and, on every call, the person's OIDC ID token (forwarded by oauth2-proxy) in `X-Autosre-User-Token`.

```yaml
api_actors:
  - name: wiki
    class: delegate
oidc_issuer_url: https://identity.unkin.net/application/o/autosre/
oidc_audience: autosre
oidc_user_group: akP-autosre-user
oidc_approver_group: akP-autosre-approver
```

- A delegate token alone reads nothing: a read (`GET` endpoints) without a user token is refused `401`, and a write (`POST` triage or issue) without one `403`. Reads and writes verify the user token the same way and need a user in `oidc_user_group`; only a triage move to `will_fix` or `wont_fix` and an [agent queue](#agent-queue-api) move also need `oidc_approver_group`. autosre verifies the user token itself: an asymmetric signature (RS, PS, ES or EdDSA; `none` and HMAC are refused whatever the issuer advertises) against the issuer's JWKS, `iss` equal to `oidc_issuer_url`, `aud` containing `oidc_audience`, a non-empty `sub`, and `exp` and `nbf` each with 30s leeway. Discovery happens on first use and a failed one is retried after 10s; the JWKS is cached and refetched when a token names a key it does not hold, at most once every 10s, so a key rotated in less than 10s after the last fetch is accepted once that window passes. A bad token is `401`; a user outside `oidc_user_group` is `403`; an issuer whose discovery or JWKS cannot be fetched is `503`.
- The verified user becomes the actor: class `human`, name from `preferred_username` (else `email`, only when `email_verified` is `true`), `approver` only when the groups claim holds `oidc_approver_group`. A user whose name matches, ignoring case, any `api_actors` name, `api` or `autosre` is refused `403`, so a delegated call cannot be recorded as a static actor's. Nothing else in the request names the actor.
- Triage by a delegated user records that name and class `human`, plus the delegate in `via` and the token's `sub` in `subject`, on both the `incident_events` row and the incident (`triage_via`, `triage_subject`, shown in the API when set); logs add `via=<delegate>`. Direct callers leave both empty.
- Any other token's `X-Autosre-User-Token` header is ignored: static `human` and `llm` actors keep their configured identity.

The database comes from the environment only, via [golib `pg.DSNFromEnv`](https://github.com/IUCLabs/golib#pg) with prefix `AUTOSRE_`: `AUTOSRE_DATABASE_URL`, else `AUTOSRE_DBHOST`, `AUTOSRE_DBPORT`, `AUTOSRE_DBUSER`, `AUTOSRE_DBPASS`, `AUTOSRE_DBNAME`, `AUTOSRE_DBSSL`, falling back to the libpq `PG*` variables.

## Alert inbox

Alerts reach the `inbox` table two ways:

- **Webhook.** Point an Alertmanager `webhook_configs` entry at `/api/v1/alertmanager` with `http_config.authorization.credentials` set to the same token as `AUTOSRE_WEBHOOK_TOKEN`. The handler validates the payload, stores every alert in one transaction and only then returns 200. An alert containing a NUL character (`\u0000`), which Postgres cannot store, is skipped and counted while the rest of the batch is stored. A bad token is 401, an oversized body 413, an invalid payload 400 (Alertmanager does not retry 4xx), a database failure 503 (Alertmanager retries 5xx).
- **Poll.** Every `poll_interval`, `GET <url>/api/v2/alerts/groups?silenced=false&inhibited=false&muted=false` on each of `alertmanager_urls` repairs gaps from missed webhooks. The groups endpoint is used because `/api/v2/alerts` ignores `mute_time_intervals`/`active_time_intervals`; an alert in several groups is stored once, and malformed or unstorable alerts are skipped and counted. A store failure, including a write that exceeds `poll_timeout`, counts in `store_errors_total`, not `poll_errors_total`. List every Alertmanager replica: they gossip, but a replica can lag. A failing URL is logged and counted; the others still run. Only the [leader](#leader-election) polls.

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

- An incident is open until its triage state is `closed`, whatever its alert status (`firing`/`resolved`, stored in `state`). A partial unique index allows at most one open incident per fingerprint. Each fingerprint is handled under a transaction-scoped advisory lock, so two replicas cannot both open one, and under a savepoint, so one failing fingerprint is retried next pass without holding back the rest.
- Rows are replayed per fingerprint in alert time (`starts_at`, firing before resolved), not arrival order. An incident remembers the newest episode (`episode_starts_at`) it has seen, so a late firing for an already resolved episode, or a late resolve of an older episode, changes nothing.
- Firing with no incident opens one; firing while firing attaches. A resolve sets the alert status to `resolved` with the alert's `endsAt` as `resolved_at`; it never changes the triage state.
- A refire on an incident that is not `closed` attaches to it however long ago it resolved, and bumps `reopen_count`. Once the incident is `closed`, a new episode opens a new incident linked `recurrence_of` the closed one (see [Incident links](#incident-links)).
- A new episode on a `fixed` incident means the fix did not hold: `autosre` moves it back to `investigating` (with an `incident_events` row, reason `alert refired after fixed`) and the episode attaches to it as above. A repeat or the resolve of the episode it was fixed in leaves it `fixed`.
- A new episode on a `wont_fix` incident (a refire, or a newer episode seen only while it was still firing or only by its resolve) bumps `wont_fix_refires` instead of `reopen_count` and raises nothing; it is recorded as outcome `refired_wont_fix` (or `refired_wont_fix_resolved`), not as a reopen.
- A `duplicate` incident keeps its own episode's events but takes no new episode: the next one makes `autosre` close it (with an `incident_events` row, reason `new alert episode after duplicate`) and opens a new incident, linked `recurrence_of` it like any incident opened after a closed one.
- An incident `closed` while its alert is still `firing` (closed through the API, or a duplicate closed as above) is set `resolved` with the new episode's start as `resolved_at` when the alert's next episode arrives, in the same transaction that opens the new incident and with no extra `incident_events` row; once the new incident exists the old episode's late resolve is ignored, so nothing else would resolve it.
- A resolve with no incident (its firing was missed or has not been processed yet) records an incident that is already resolved.
- An event older than the latest incident's first alert, ignored because it belongs to an earlier incident, is marked processed with no `incident_id`.
- Fingerprints are locked in advisory-lock-key order (then fingerprint), so two replicas never take two colliding keys in opposite orders.
- Every new incident gets an opaque public `ref` (`inc-<16 hex>`) that issue API requests link to with `incident_ref`, starts in triage state `new`, and gets a creation row in `incident_events`. An incident inserted by a pre-triage replica during a rolling deploy gets its missing creation row the next time the processor or a triage call touches it. Incidents queue no issues themselves; issues submitted for one wait behind the [will_fix gate](#will_fix-gate).

| Metric | Labels |
| --- | --- |
| `autosre_incidents_firing` | - (gauge: incidents whose alert is firing, read from the database after each pass) |
| `autosre_incidents_active` | `triage_state` (gauge: incidents not `closed`, by triage state, read from the database after each pass) |
| `autosre_incidents_opened_total` | - (includes incidents recorded already resolved) |
| `autosre_incidents_reopened_total` | - (refires on `wont_fix` incidents are not counted) |
| `autosre_incidents_resolved_total` | - (includes `closed` incidents still firing that the next episode resolved; per replica and reset on restart, so use the gauges for current counts) |
| `autosre_incidents_processing_errors_total` | `stage` (`batch`: nothing committed; `fingerprint`: one fingerprint's rows left pending) |
| `autosre_incidents_inbox_rows_processed_total` | `outcome` (`ignored`, `attached`, `opened`, `reopened`, `resolved`, `opened_resolved`, `reopened_resolved`, `refired_wont_fix`, `refired_wont_fix_resolved`) |

### Incident grouping

Not wired up yet: these keys are validated but nothing groups incidents. An alert's group key is the hex sha256 of its `alertname` and the sorted `name=value` pairs of its group-by labels (each field length-prefixed, so no two label sets encode alike; an empty label counts as absent). The group-by labels come from the first of:

1. `group_rules[alertname]`: `by` lists them, `ignore` adds to `group_ignore_labels`, `disabled` never groups the alert.
2. The rule's `sre_group_by` annotation: comma-separated label names (spaces allowed), or `none` to never group. An invalid list is ignored for the default.
3. Every label but `group_ignore_labels`, so `HostPackageUpdatesFailing` on 35 hosts, differing only in `host`, is one group.

An alert without `alertname` is never grouped, and different alertnames never share a key.

### Storm limits

A burst of alerts must not become a burst of incidents. Before the processor creates an incident (a first firing, a resolve with no incident, or a new episode after `closed`) it counts the incidents created in the last `storm_window`, overall and for the alert's `alertname`. At `storm_global_limit` or `storm_rule_limit` the limit trips:

- A row in `storms` records the storm (`scope` `global` or `rule`, the rule for a per-rule storm, `hold_until`). New incidents in that scope are held until `hold_until`, one window after the trip: the inbox row, and every later row of its fingerprint in the batch, stays unprocessed with `deferred_until` and `storm_id` set, and the processor skips it until the hold ends. Nothing is dropped; an event that only attaches to an existing incident is never held unless an earlier event of its fingerprint in the batch was. A held alert that resolves meanwhile still gets its (resolved) incident once the hold ends.
- **One storm notice.** The storm opened while every other storm has ended is the notice (one still in its calm window counts as ongoing, so another scope first tripping as a hold lapses gives no second notice): `storms.notice` is true, a single `warn` log line `incident storm: new incidents are held` (scope, hold end, limits; never the rule name, which is a label value and only logged at `debug`) and `autosre_storm_notices_total`. A limit tripping again within a window after the hold ends extends the same storm (`trips` goes up) instead of opening another, and a second scope tripping during a storm adds its row without a notice. A storm ends (`ended_at`) once it has been calm for a full window after its hold.
- After a hold, held rows are claimed ahead of new rows, oldest hold first and then in arrival order, but within a batch fingerprints are processed in lock order, so which held alerts are admitted first is not arrival order; they are admitted up to the limits again, so fifty alerts at once give at most `storm_global_limit` incidents per window and one notice.
- Admission runs under a transaction-scoped advisory lock taken with `pg_try_advisory_xact_lock`, so replicas count each other's committed incidents exactly. A replica that finds the lock taken never waits (it holds fingerprint locks, so waiting could deadlock): it leaves that fingerprint for the next pass and counts it in `autosre_storm_lock_busy_total`. Logs and counters for a storm are written only after its transaction commits.
- Everything runs on the processor's clock: each new incident's `admitted_at` is the processor's time when it was inserted, window counts are measured back from the processor's time, and holds (`hold_until`, `deferred_until`) and calm windows use it too, so a batch's own new incidents always count however far the database clock is off. `created_at` stays the database's time and is not used for storm limits.

| Metric | Labels |
| --- | --- |
| `autosre_storm_notices_total` | - (one per storm) |
| `autosre_storm_trips_total` | `scope` (limits tripped, opening or extending a storm) |
| `autosre_storm_deferred_rows_total` | - (holds placed on inbox rows, not distinct rows: a row held twice counts twice) |
| `autosre_storm_lock_busy_total` | - (fingerprints left for the next pass while another replica held the storm lock) |
| `autosre_storms_holding` | `scope` (gauge: storms whose hold is in force, read from the database after each pass) |
| `autosre_storm_held_rows` | - (gauge: inbox rows waiting for a hold to end, read from the database after each pass) |

## Triage API

Both endpoints take any API token (`Authorization: Bearer <token>`); the token's actor decides which transitions it may make. A [delegate](#delegates) lists and triages only as the verified person in `X-Autosre-User-Token`.

| State | Meaning | Reached from | Who may set it |
| --- | --- | --- | --- |
| `new` | Raised, nobody has looked | (creation) | autosre |
| `investigating` | Being looked at | `new`, `needs_info`; `fixed`; reopen from `wont_fix`, `duplicate`, `closed` | `llm` and `human` from `new`/`needs_info`; `human` from `fixed` and on reopen from `duplicate`/`closed`; `human` approver only on reopen from `wont_fix`; autosre from `fixed` when the alert refires |
| `needs_info` | Blocked on a question | `investigating` | `llm`, `human` |
| `will_fix` | Accepted; its held issues are released to the writer | `new`, `investigating`, `needs_info` | `human` approver only |
| `wont_fix` | Declined; its held issues are cancelled | `new`, `investigating`, `needs_info` | `human` approver only |
| `duplicate` | Same cause as another incident, named by `duplicate_of`; its held issues are cancelled | `new`, `investigating`, `needs_info` | `llm`, `human` |
| `fixed` | Every issue raised from it is closed | `will_fix` | `human` approver only; autosre's issue poller |
| `closed` | Done; the next refire opens a new incident | `fixed`, `duplicate` | `human`; autosre closes a `duplicate` when its alert starts a new episode, and a `fixed` incident whose alert has stayed resolved for `incident_cooldown` |

Only the newest incident for an alert can be reopened from `closed`; reopening an older one is refused with `409`, since the processor follows the newest incident and would otherwise leave it firing for good. `wont_fix`, `duplicate` and `needs_info` need a `reason`. autosre itself (actor `autosre`, class `system`) may make the same `investigating`, `fixed` and `closed` moves as a person, and `will_fix` to `fixed` without approval, but never `will_fix` or `wont_fix`; nothing sets `will_fix` automatically.

`POST /api/v1/incidents/{ref}/triage` with `Content-Type: application/json`:

```json
{"state": "wont_fix", "reason": "known flake in the exporter", "expected_state": "investigating"}
{"state": "duplicate", "reason": "same disk as the other alert", "duplicate_of": "inc-4f1c09a2b7d3e816"}
```

`duplicate_of` is required with `state` `duplicate` and refused with any other state; it must name another existing incident that is not, through its own `duplicate_of` links, already a duplicate of this one. `expected_state` is optional; when set and the incident is in another state the call is refused, so a caller acting on an old read cannot overwrite a newer decision. A call that names the current state changes nothing and returns `"changed": false`, provided the actor may set that state at all; repeating `duplicate` with a different `duplicate_of` is refused with `409` (reopen it first). A `duplicate` recorded before links existed has no `duplicate_of` link; repeating `duplicate` on it checks the named target like a move would and writes the link, citing the event that made it a duplicate, and returns `"changed": true`.

| Response | When |
| --- | --- |
| `200` `{"incident": {...}, "changed": true\|false, "issues_released": n, "issues_cancelled": n}` | moved, or already there; the counts appear only when the move released or cancelled held issues |
| `400` `{"error", "field"}` | body not one JSON object of `state`, `reason`, `expected_state`, `duplicate_of`; unknown state; missing or invalid `reason` (at most 2000 characters, no control characters); `duplicate_of` missing for `duplicate`, given for another state, not an `inc-` ref, the incident itself, or naming no incident |
| `401` | missing or unknown token, or a delegate's user token failed verification |
| `403` | the actor's class (or missing approver right) may not set that state, or a delegate sent no user token or one for a user outside `oidc_user_group` or whose name is reserved or matches a static actor |
| `404` | no such incident |
| `409` | the move is not allowed from the current state, `expected_state` did not match, reopening would give the alert a second open incident or the incident is not the alert's newest, `duplicate_of` would make a cycle, or the incident is already a duplicate of another incident |
| `503` | the store failed, or a delegate's user token could not be checked because the issuer is unreachable |

Every move updates `triage_state`, `triage_reason`, `triage_actor`, `triage_actor_class`, `triage_via`, `triage_subject` and `triage_at` on the incident and inserts an `incident_events` row with the old and new state, actor, class, reason, time and, for a [delegated](#delegates) user, `via` and `subject`, in one transaction, together with releasing or cancelling the incident's held issues (see [will_fix gate](#will_fix-gate)). The move takes the alert's fingerprint lock before the incident's row lock, the same order as the incident processor, so a triage call and a processing pass on the same alert run one after the other.

`GET /api/v1/incidents` lists incidents newest first. Query parameters, all optional; unknown or repeated ones are refused:

| Parameter | Meaning |
| --- | --- |
| `state` | triage states, comma-separated or repeated |
| `open` | `true`: not `closed`; `false`: `closed` |
| `alert_status` | `firing` or `resolved` |
| `stale_wont_fix` | `true`: `wont_fix` incidents set at least 30 days ago whose alert is firing now or fired again after those 30 days, for review |
| `q` | search text, 1 to 200 characters on one line: matches the incident ref exactly, or appears (case-insensitive, literally; `%` and `_` are not wildcards) in the triage reason or any label or annotation value; keys are not searched |
| `label` | `name=value`, repeated up to 10 times; every one must be a label with exactly that value |
| `limit` | 1 to 500, default 100 |
| `before` | the `next` value of the previous page (an `inc-` ref; one that names no incident is a 400) |

The response is `{"incidents": [...], "next": "<ref>"}`; `next` is present when the page is full. Each incident shows `ref`, `alert_status`, `labels`, `annotations`, `first_starts_at`, `episode_starts_at`, `resolved_at`, `reopen_count`, `wont_fix_refires`, the triage fields, `created_at` and `links`. A missing or unknown token, or a delegate's missing or failed user token, is `401`; a delegated user outside `oidc_user_group`, or one whose name is reserved or matches a static actor, `403`; an unreachable issuer `503`. Reads are not counted in `autosre_triage_requests_total`. Filters combine with AND, and a search pages like any other list. `q` has no index behind it, so a rare term walks the table back from `before` until the page fills.

Reads are bounded so they never starve the processor, triage or the issue writer, which share the database pool: the incident list, incident detail and issue list run read-only, each with a 5 s deadline that is also set as the transaction's `statement_timeout`, and at most half the pool's connections (at least one) serve them at once. A read that waits past its deadline for a slot, or runs past it, gets `503` with `Retry-After: 1`.

### Incident detail

`GET /api/v1/incidents/{ref}` takes any API token, as the list does; it takes no locks and writes nothing (one `REPEATABLE READ, READ ONLY` transaction for the incident, links, timeline and issues).

```json
{
  "incident": {"ref": "inc-3f6c...", "alert_status": "firing", "labels": {...}, "annotations": {...}, "triage_state": "investigating", "links": [...], ...},
  "links_truncated": false,
  "events": [
    {"to_state": "new", "actor": "autosre", "actor_class": "system", "created_at": "..."},
    {"from_state": "new", "to_state": "investigating", "actor": "sam", "actor_class": "human", "reason": "...", "created_at": "..."}
  ],
  "events_truncated": false,
  "issues": [{"ref": "iss-91c2...", "state": "held", "title": "bug: ...", "target": "github:IUCLabs/argocd-apps", ...}],
  "issues_truncated": false,
  "suggested": {"target": "github:IUCLabs/argocd-apps", "target_allowed": true, "summary": "Pods restart in a loop"},
  "runs": [{"run_id": "inv-7f3a", "status": "succeeded", "actor": "investigator", "actor_class": "llm", "created_at": "...", "updated_at": "...", "has_transcript": true}],
  "findings": [{"run_id": "inv-7f3a", "kind": "cause", "text": "...", "evidence": [{"type": "logs", "ref": "..."}], "actor": "investigator", "actor_class": "llm", "created_at": "..."}],
  "recommendations": [{"run_id": "inv-7f3a", "state": "will_fix", "rationale": "...", "confidence": "high", "actor": "investigator", "actor_class": "llm", "created_at": "..."}]
}
```

- `incident` is the same object the list returns. Its `links` hold every outbound link and the newest 1000 inbound ones; past that `links_truncated` is `true`.
- `events` is the `incident_events` timeline oldest first; the creation event has no `from_state`. Each has a `kind`: `triage` for a transition, `run`, `finding` or `recommendation` for an [investigation](#investigation-api) write, or `queue` for an [agent queue](#investigation-jobs) change, whose `from_state` and `to_state` are both the state it was made in and whose `reason` says what was written. An event made by a person through a [delegate](#delegates) also carries `via` and `subject`. Past 1000 events only the newest 1000 are returned and `events_truncated` is `true`.
- `issues` are the incident's issues newest first, as in the [issue list](#issue-list), at most 100; past that `issues_truncated` is `true` and `GET /api/v1/issues?incident=<ref>` pages the rest.
- `runs`, `findings` and `recommendations` are the incident's [investigation](#investigation-api) results, oldest first, each with its actor, class and, for a delegated person, `via`; always present, empty when there are none. A run's `has_transcript` says whether it stored a [transcript](#run-transcripts); the text itself is never part of the detail.
- `suggested` comes from the firing rule's annotations: `target` is `sre_issue_repo` in `provider:path` form (a bare `owner/repo` means `github`), spelt as in `issue_allowed_repos` when listed there; `target_allowed` says whether the issue API would accept it (`false` when no provider is configured, the target is not allowlisted, or the annotation does not parse, in which case `target` is absent). `summary` is `sre_public_summary`, trimmed. Both only pre-fill: a submitted issue is checked and scrubbed like any other.

| Response | When |
| --- | --- |
| `200` | the body above |
| `401` | missing or unknown token, or a delegate's missing or failed user token |
| `403` | a delegated user outside `oidc_user_group`, or one whose name is reserved or matches a static actor |
| `404` | not an `inc-` ref, or no such incident |
| `503` | the store failed, the read timed out (with `Retry-After`), or the OIDC issuer is unreachable for a delegate's user token |

### Investigation API

An investigator (an `llm` [API actor](#api-actors)) or a person (a `human` token, or a [delegate](#delegates) with a verified `X-Autosre-User-Token`; without one the write is `403`) records what it found. All three endpoints take `Content-Type: application/json`, one JSON object of at most 128 KiB with no unknown fields; strings are trimmed, and text refuses control and invisible characters (line breaks are allowed where noted). Nothing here changes `triage_state`: a recommendation is for a person to accept through [triage](#triage-api), and an `llm` still cannot set `will_fix` or `wont_fix`. Each write adds an `incident_events` row (`kind` `run`, `finding` or `recommendation`) with the actor, class and, for a delegated person, `via` and `subject`, in the same transaction, under the incident's row lock.

`POST /api/v1/incidents/{ref}/runs` starts a run or reports its status:

```json
{"run_id": "inv-7f3a", "status": "running"}
{"run_id": "inv-7f3a", "status": "failed", "error": "turn budget exhausted"}
```

`run_id` is the caller's id, a Kubernetes name (1 to 63 of `a-z 0-9 -`, starting and ending with a letter or digit), unique per incident. A run starts `queued` or `running` and moves forward to `succeeded` or `failed`, which are final; `error` (at most 2000 characters, line breaks allowed) is required with `failed` and refused otherwise. Repeating the current status changes nothing and returns `"changed": false`. Only the actor that started a run (same name and class, and for a delegated person the same OIDC `sub`) may report on it or write under it, with one exception so a run whose investigator died does not stay open forever: autosre (the `system` actor) or any person may move another actor's open run to `failed`, with an `error`, and to nothing else; the run keeps its owner and the event records who failed it. An `llm` may start at most 50 runs per incident, counted over `llm` runs only; people are not capped, so a looping investigator cannot lock them out. The response is `200` `{"run": {...}, "changed": true|false}`.

`POST /api/v1/incidents/{ref}/findings` adds a finding:

```json
{"run_id": "inv-7f3a", "kind": "cause", "text": "The node's root disk filled at 02:10.", "evidence": [{"type": "metrics", "ref": "node_filesystem_avail_bytes{mountpoint=\"/\"}"}, {"type": "incident", "ref": "inc-4f1c09a2b7d3e816"}]}
```

`kind` is `observation`, `hypothesis`, `cause`, `impact` or `mitigation`; `text` is required, at most 4000 characters, line breaks allowed. `run_id` is required for an `llm` actor and optional for a person (who may add a finding outside any run); when set it must name an open run of this incident started by the caller. `evidence` is at most 20 items of `type` `metrics`, `logs`, `kube`, `incident` or `link` and a one-line `ref` of at most 1000 characters: an `incident` ref must be another `inc-` ref and a `link` an `http`/`https` URL with no credentials. Evidence is shown as text, never followed. An `llm` may add at most 200 findings per incident, counted over `llm` findings only; people are not capped. The response is `201` `{"finding": {...}}`. A write is safe to retry: repeating a finding the same actor already made (same `run_id`, `kind`, `text` and `evidence`) adds nothing and no event, and returns the stored finding with `200`; the same text with other evidence is a new finding (`201`). The repeat check comes before the open-run check, so a retry that lands after its run finished still gets `200`; a new finding under a finished run is `409`.

`POST /api/v1/incidents/{ref}/recommendations` records a run's recommendation:

```json
{"run_id": "inv-7f3a", "state": "will_fix", "rationale": "Log rotation is unbounded; cap it in the chart.", "confidence": "high"}
{"run_id": "inv-7f3a", "state": "duplicate", "duplicate_of": "inc-4f1c09a2b7d3e816", "rationale": "Same node and disk.", "confidence": "medium"}
```

`run_id` is required and must name an open run of this incident started by the caller; a run makes one recommendation. `state` is `needs_info`, `will_fix`, `wont_fix` or `duplicate`; `duplicate_of` is required with `duplicate` and refused otherwise, and must name another existing incident. `confidence` is `low`, `medium` or `high`; `rationale` is required, at most 4000 characters, line breaks allowed. The response is `201` `{"recommendation": {...}}`.

| Response | When |
| --- | --- |
| `400` `{"error", "field"}` | body not one JSON object of the endpoint's fields (including anything after it), a field of the wrong type, or any check above failed; an `llm` finding has no `run_id`; `run_id` names no run of this incident; `duplicate_of` names no incident |
| `401` | missing or unknown token, or a delegate's user token failed verification |
| `403` | a delegate sent no user token, or one for a user outside `oidc_user_group` or whose name is reserved or matches a static actor; a `system`-class actor did anything but fail an existing run; the run belongs to another actor (and the call is not a person failing it) |
| `404` | not an `inc-` ref, or no such incident |
| `409` | the run status would move backwards or start finished, or the run has finished; the run already has a recommendation; an `llm` hit its 50-run or 200-finding cap |
| `415` | `Content-Type` is not `application/json` |
| `503` | the store failed, or a delegate's user token could not be checked because the issuer is unreachable |

### Run transcripts

An investigator saves the text of each LLM session a run held, so people can review what it was asked, what it did and what it cost. Transcripts are private: they keep hosts, addresses and URLs readable, unlike the public issue scrub.

`POST /api/v1/incidents/{ref}/runs/{run_id}/transcript` stores one session:

```json
{"seq": 1, "prompt": "...", "output": "...", "structured": "{...}", "error": "", "subtype": "success", "is_error": false, "stop_reason": "end_turn",
 "model": "claude-opus-5-5", "cost_usd": 1.25, "turns": 12, "duration_ms": 60000, "duration_api_ms": 50000, "input_tokens": 1000, "output_tokens": 200,
 "cache_read_tokens": 500, "cache_creation_tokens": 100, "session_id": "...", "truncated": false}
```

Only an `llm` actor may write, and only to an open run of this incident it started (the same ownership rule as findings). It takes `Content-Type: application/json`, one JSON object of at most 6403456 bytes (about 6.1 MiB, enough for every field at its cap with each character `\u`-escaped) with no unknown fields. `seq` numbers the run's sessions from 1 to 10. `prompt` is required; `prompt` may be at most 512 KiB, `output` and `structured` 256 KiB each, and `error` 16 KiB, counted in bytes of UTF-8 both as sent and once scrubbed (escaping a hidden character makes it up to eight bytes, so text full of them can be refused although it fit as sent), and stored as sent apart from the scrub below. `subtype`, `stop_reason`, `model` and `session_id` are optional, trimmed, one line of at most 200 characters with no control, format, bidi or line or paragraph separator characters. The numbers must not be negative (`turns` at most 2147483647). `truncated` is the investigator saying it cut the session to fit.

Before storing, autosre scrubs the text itself, whatever the investigator did: it replaces credentials with `[redacted:<kind>]` (`anthropic_key` for `sk-ant-…`, `bearer` for a `Bearer` value of 16 or more characters that has a digit, or one of `._=-` and both cases, keeping the word `Bearer`, `jwt`, `vault_token` for `hvs.`/`hvb.`/`hvr.`, and for a legacy `s.`/`b.` token right after `VAULT_TOKEN=` or `X-Vault-Token:`, `github_token` for `gh[pousr]_…` and `github_pat_…`, `aws_access_key_id` for `AKIA…`/`ASIA…`, `aws_secret_access_key` for a 40-character secret after `aws_secret_access_key`, `secret_access_key` or `SecretAccessKey` and `=` or `:`, keeping the name (a key name may be quoted, also with JSON-escaped `\"`), and `private_key` for a private key: each `-----BEGIN … PRIVATE KEY-----` marker (PEM, OpenSSH, or `PGP PRIVATE KEY BLOCK`) and its `END` marker are replaced, and in between, up to the `END` marker or else 100 lines or 16 KiB, so are key-like base64 runs (40 or more characters, 16 or more with a digit or `+`, or a `=`-padded last line) wherever they sit on a line, across newlines and escaped `\n`/`\\n`; line prefixes such as line numbers, `> `, timestamps and colour codes, armor headers such as `Comment:`, and prose stay visible, so a fake header hides nothing but key-like runs, markers only whitespace apart merge into one, and a key counts once; prefixed tokens are caught even right after `_`, an ANSI colour code or an escaped `\n`/`\t`, and `AKIA`/`ASIA` only after a non-alphanumeric, such an escape or code, or the start of the text, and only when no letter or digit follows its 20 characters) and counts them in `redactions`, then writes every control, format and bidi character other than newline and tab as visible text such as `\u{202E}` instead of dropping it, so a reader sees it was there. `bytes` is the stored size of the four text fields. The scrubber is `internal/redact`.

The response is `201` `{"transcript": {"run_id", "seq", "truncated", "redactions", "bytes", "created_at"}}`, without the text. A transcript is written once: repeating the same body for a stored `seq` returns `200` and the stored receipt; a different body under that `seq` is `409`. Transcripts add no timeline event.

`GET /api/v1/incidents/{ref}/runs/{run_id}/transcript` returns `{"run_id": "...", "transcripts": [...]}`, every stored session of the run in `seq` order with all the fields above plus `redactions`, `bytes` and `created_at`; `[]` when the run has none. Only people may read it: a `human` token or a delegate with a verified user token; `llm` tokens are `403`. It is a read like the incident detail, bounded by the same read slots and timeout.

| Response | When |
| --- | --- |
| `400` `{"error", "field"}` | (POST) body not one JSON object of these fields, a field of the wrong type, over the body cap or a field over its cap as sent or once scrubbed, or any check above failed |
| `401` | missing or unknown token, or a delegate's missing (GET) or failed user token |
| `403` | (POST) a caller other than an `llm`, or a run another actor started; (GET) a caller other than a person |
| `404` | not an `inc-` ref or run id, or no such incident or run |
| `409` | (POST) the run has finished, or `seq` already holds a different transcript |
| `415` | (POST) `Content-Type` is not `application/json` |
| `503` | the store failed, or (GET) the read timed out or ran out of read slots, with `Retry-After` |
### Agent queue API

Mounted with the [triage API](#triage-api); both endpoints answer `404` unless `agent_image` is set, and use the same `agent_max_incident_age` as the [Job controller](#investigation-jobs).

`GET /api/v1/agent/queue` takes any API token, as the incident list does, and reads in one read-only snapshot:

```json
{"version": 12, "can_reorder": true, "max_concurrent": 3,
 "waiting": [{"ref": "inc-4f1c09a2b7d3e816", "alertname": "DiskFull", "severity": "critical", "created_at": "...", "pinned": true, "position": 1},
             {"ref": "inc-0b2e7d1c9a4f3e85", "alertname": "PodCrashLooping", "created_at": "...", "pinned": false}],
 "waiting_truncated": false,
 "running": [{"ref": "inc-...", "run_id": "auto-...", "status": "running", "created_at": "...", "job_started": true, "job": "autosre-auto-..."}],
 "recent": [{"ref": "inc-...", "run_id": "auto-...", "status": "failed", "error": "...", "updated_at": "..."}]}
```

`waiting` is in the order runs are queued, at most 200 (`waiting_truncated` past that); `position` is an incident's place among the pinned ones and absent when it is ordered automatically. `running` are open automatic runs oldest first, with the Job name once it was created; `recent` are automatic runs that finished in the last 24 hours, newest first, at most 20. `can_reorder` is whether the caller may move incidents: a `human` approver, or a delegate whose verified user is in `oidc_approver_group`.

`POST /api/v1/agent/queue/moves` with `Content-Type: application/json` and one JSON object of at most 16 KiB:

```json
{"ref": "inc-0b2e7d1c9a4f3e85", "before": "inc-4f1c09a2b7d3e816", "expected_version": 12}
{"ref": "inc-0b2e7d1c9a4f3e85", "before": "", "expected_version": 12}
{"ref": "inc-0b2e7d1c9a4f3e85", "unpin": true, "expected_version": 12}
```

The first puts `ref` in front of `before`, the second puts it last, both pinning it and everything above it; the third returns it to the automatic order (`before` is refused with `unpin`). `expected_version` is the `version` of the read the move was made from. The response is `200` `{"changed", "version", "queue"}` with the queue read after the move (`queue` is absent if that read failed; the move is stored). Unpinning an incident that was not pinned returns `"changed": false`.

| Response | When |
| --- | --- |
| `400` `{"error", "field"}` | not one JSON object of these fields (including anything after it), a field of the wrong type, `ref` or `before` not an `inc-` ref, `expected_version` missing or negative, `before` with `unpin` |
| `401` | missing or unknown token, or a delegate's user token failed verification |
| `403` | the caller is not a human approver: a non-approver, an `llm` or `system` actor, or a delegate without an approver user token |
| `404` | investigation Jobs are off |
| `409` `{"field": "expected_version"}` | the queue changed since `expected_version`, or `ref` or `before` is no longer waiting; read it again |
| `415` | `Content-Type` is not `application/json` |
| `503` | the store failed, or a delegate's user token could not be checked |

`autosre_agent_queue_requests_total` counts requests by `endpoint` (`read`, `move`, `unpin`) and `outcome`.

### Incident links

`incident_links` holds directed links between incidents: the `from` incident is `kind` the `to` incident.

| Kind | Written by | When |
| --- | --- | --- |
| `recurrence_of` | autosre | A new episode after `closed` (including a `duplicate` autosre closed on that episode) opens a new incident; it is linked to the closed incident it follows, in the transaction that creates it, citing its creation event. |
| `duplicate_of` | the triage caller | A move to `duplicate` with `duplicate_of`, in the transition's transaction, citing its `incident_events` row. Reopening the incident to `investigating`, from `duplicate` or from a `closed` duplicate, retires the link (`retired_at`, `retired_event_id` citing the reopen); closing a duplicate keeps it. |
| `related` | nobody yet | Reserved for manual links (phase 3). |

Each link records its actor and actor class. An incident has at most one active `duplicate_of` and one `recurrence_of`. Moves to `duplicate` are serialised by an advisory lock, taken after the fingerprint lock and before the row lock, so two opposite moves cannot both pass the cycle check. Triage and the processor lock incident rows `FOR NO KEY UPDATE`, which a link's foreign key share lock on its target never waits on, so a move to `duplicate` cannot deadlock with a processor pass holding the target's row while it waits for the duplicate's fingerprint.

Every incident the API returns carries `links`, its active links in both directions, oldest first:

```json
"links": [
  {"kind": "recurrence_of", "direction": "outbound", "ref": "inc-0a1b...", "actor": "autosre", "actor_class": "system", "created_at": "..."},
  {"kind": "duplicate_of", "direction": "inbound", "ref": "inc-9c8d...", "actor": "investigator", "actor_class": "llm", "created_at": "..."}
]
```

`outbound` means this incident is `kind` of `ref`; `inbound` means `ref` is `kind` of this incident.

| Metric | Labels |
| --- | --- |
| `autosre_triage_requests_total` | `outcome` (`changed`, `unchanged`, `invalid`, `forbidden`, `conflict`, `not_found`, `unauthorized`, `error`) |
| `autosre_incident_transitions_total` | `to`, `actor_class` |
| `autosre_investigation_requests_total` | `endpoint` (`run`, `finding`, `recommendation`, `transcript`), `outcome` (`created`, `changed`, `unchanged`, `invalid`, `forbidden`, `conflict`, `not_found`, `unauthorized`, `error`) |
| `autosre_transcript_reads_total` | `outcome` (`read`, `forbidden`, `not_found`, `unauthorized`, `error`) |

## Issue API

`POST /api/v1/issues` with any [API token](#api-actors) (a [delegate](#delegates) also needs a verified `X-Autosre-User-Token`, here and on `GET`: without one a submission is `403` and a `GET` `401`; a failed token is `401`, a user outside `oidc_user_group` or with a reserved name `403`, an unreachable issuer `503`) as `Authorization: Bearer <token>` and `Content-Type: application/json` queues an issue. autosre checks every field, scrubs text bound for a public target, renders the body from a fixed layout and creates the issue itself; callers never write to the provider. The body is at most 256 KiB, unknown fields are rejected, and every string is trimmed.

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
| `incident_ref` | required for `bug`, optional for `feat` | `inc-<16 hex>` of an existing incident; the issue belongs to it and waits behind the [will_fix gate](#will_fix-gate) |
| `evidence` | optional, private targets only | 1 to 20 items of up to 2000 characters, multi-line; each is rendered in its own fenced block so markup and mentions stay inert |

The rendered body may be at most as long as the target's provider allows (`Capabilities().MaxBody`; 65536 characters for GitHub, 0 meaning no limit). A request whose fields fit but whose body does not is a 400 naming `evidence` (or `body` when there is none).

No field may hold control or invisible format characters, an HTML comment (`<!--`, `-->`) or the marker prefix, so a caller cannot forge another issue's marker. A target is private when it is listed in `issue_private_repos` or its provider is private as a whole. For other targets, the title and every `problem`, `expected`, `actual`, `need`, `reproduce`, `proposal` and `acceptance` value must pass the scrub, which fails closed on URLs (including `www.` and `hxxp`), email addresses, `@` mentions, IPv4 and IPv6 addresses (also with a stray `:` or zone beside them, as in `host:2001:db8::1`), issue and pull request references that GitHub would autolink (`#45`, `owner/repo#12`, `GH-7`), dotted names ending in a word (hostnames and FQDNs, and so file names such as `main.go` too; decimals, versions and `e.g.` pass), token-like strings (`ghp_`/`gho_`/`ghs_`/`ghu_`/`ghr_`, `github_pat_`, JWTs, AWS and Slack keys, PEM private keys, 32+ hex or 40+ base64 characters) and HTML tags. It folds zero-width characters, full-width `@ : / .` and defanged dots (`[.]`, `(dot)`) first.

| Response | When |
| --- | --- |
| `202` `{"ref", "state": "pending"\|"held", "target", "provider", "repo"}` | stored: `pending` when queued for the writer, `held` when its incident is not `will_fix` |
| `200` the existing issue's status | same `idempotency_key` and the same request (after trimming, and with the target in canonical form) |
| `400` `{"error", "fields": [{"field", "message"}]}` | any field invalid, including an unknown `incident_ref`, a target that is unknown, unconfigured or not allowlisted, and `evidence` for a public target; every invalid field is listed |
| `401` | missing or wrong token, or a delegate's user token failed verification |
| `403` | a delegate sent no user token (`401` on a `GET`), or one for a delegated user outside `oidc_user_group` or whose name is reserved or matches a static actor |
| `409` | same `idempotency_key`, different request |
| `413`, `415` | body over 256 KiB; not `application/json` |
| `422` `{"error", "fields"}` | public target and a field failed the scrub; each field names the rule it broke, never the value |
| `503` | database unavailable, or the OIDC issuer is unreachable for a delegate's user token |

`GET /api/v1/issues/{ref}` returns `{"ref", "state", "target", "provider", "repo", "external_id", "number"}`: `state` is `held`, `pending`, `created`, `failed` or `cancelled`, and `external_id` is the provider's id (for GitHub the issue number, also in `number`). The body is never returned.

### Issue list

`GET /api/v1/issues` takes any API token and lists issues newest first; it is mounted with the rest of the issue API, so only when a provider is configured. Query parameters, all optional; unknown or repeated ones (other than `state`) are a 400:

| Parameter | Meaning |
| --- | --- |
| `state` | `held`, `pending`, `created`, `failed`, `cancelled`; comma-separated or repeated |
| `incident` | an `inc-` ref: that incident's issues |
| `provider` | a provider name, such as `github` |
| `closed` | `true`: the issue poller recorded the issue closed; `false`: it did not |
| `limit` | 1 to 500, default 100 |
| `before` | the `next` value of the previous page (an `iss-` ref; one that names no issue is a 400) |

The response is `{"issues": [...], "next": "<ref>"}`; `next` is present when the page is full. Each issue shows `ref`, `state`, `target`, `provider`, `repo`, `external_id`, `number`, the rendered `title`, `incident_ref`, `attempts`, `last_error_stage`, `closed_at`, `close_reason`, `created_at` and `updated_at`; never the body. Only issues filed through the API are listed; rows left from the removed alert path have no request to show. A bad parameter is `400` `{"error", "fields": [{"field", "message"}]}`, as for a submission; a read that times out is `503` with `Retry-After` (see [Triage API](#triage-api) on bounded reads). A missing or unknown token, or a delegate's missing or failed user token, is `401`; a delegated user outside `oidc_user_group`, or one whose name is reserved or matches a static actor, `403`; an unreachable issuer `503`.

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

### will_fix gate

No issue reaches a git host until a person accepts its incident.

- A `bug` must name its incident in `incident_ref`; a `feat` may name one or stand alone. A feat with no incident is queued at once. An incident may have any number of issues, across targets and providers.
- An issue for an incident whose triage state is `will_fix` is stored `pending` and queued. For an incident in any other state, including `wont_fix`, `duplicate`, `fixed` and `closed`, it is stored `held` and the writer never sees it.
- Setting the incident to `will_fix` (a `human` approver only) moves all its `held` issues to `pending`. `wont_fix` or `duplicate` moves them to `cancelled`, which is final: a later `will_fix` after a reopen does not revive them, so resubmit with a new `idempotency_key`. Moves to other states leave held issues held.
- The release or cancel runs in the triage call's transaction, under the same fingerprint and row locks, after its `incident_events` row is written; each released or cancelled issue records that event's id in `issues.triage_event_id`. A submission reads the incident's state under a `FOR SHARE` lock, which conflicts with triage's `FOR NO KEY UPDATE` row lock, so a submit racing a `will_fix` is either released by it or sees `will_fix` and queues.
- Leaving `will_fix` (today only to `fixed`, by a person or the [issue poller](#issue-poller)) does not pull back issues already released: a person accepted them, and one may be in flight to the provider. Issues submitted afterwards are held again until the next `will_fix`.
- The writer claims and updates only `pending` rows, so `held` and `cancelled` issues are never sent.

| Metric | Labels |
| --- | --- |
| `autosre_issue_api_requests_total` | `outcome` (`accepted`, `duplicate`, `conflict`, `invalid`, `rejected_sanitiser`, `unauthorized`, `forbidden`, `error`) |

## Issues

With at least one provider configured (today: `github_app_id`), the [leader](#leader-election) runs an issue writer that, each `issue_interval`, turns up to 20 pending `issues` rows into provider issues. The GitHub provider mints an installation token from an RS256 JWT (`iat` 60s back, 9 minute life), narrowed to `issues: write`, and caches it until 5 minutes before it expires. Neither the key nor tokens are logged.

- **One writer path.** A writer claims one row at a time with `FOR UPDATE SKIP LOCKED` and a 5 minute lease (its provider calls are bounded to 2 minutes), and every later write is fenced by the lease token, so two replicas never work on one row. Each row carries its `provider`, `target` and, once written, `external_id`.
- **Crash recovery.** Every attempt after the first asks the provider for an issue created since the first attempt whose body holds the row's hidden marker `<!-- sre-incident:<ref> -->`, and adopts it instead of creating another. This covers a process dying between the create and the database write, and a create answered with a 5xx or a timeout, which is never retried blindly. GitHub lists the repo's issues newest first (all states, at most 10 pages, failing closed past that) because the search index lags new issues.
- **Retries.** A failed row backs off from 30s, doubling up to 1h. An error the provider marks permanent ends the row in `failed`. For GitHub that is an invalid repo, or a create answered 400, or 422 with a field validation body (`Validation Failed` with an `errors` list, including a `custom` "is too long" error on a field); a create 422 that may be its spam refusal, and every token or list 4xx, back off and retry. After `issue_max_attempts` tries the row ends in `failed` with stage `attempts`; that last claim still searches for the marker first, so an issue an earlier try created is adopted rather than orphaned. A row whose provider is no longer configured is retried without spending an attempt, so restoring the provider recovers it. A rate limit (GitHub: 429, or 403 with `Retry-After`, `x-ratelimit-remaining: 0` or a secondary-limit message) waits as the provider asks: inline up to 30s, otherwise as the row's next attempt. Until it lifts the provider sends nothing, and the writer claims none of that provider's rows while other providers carry on. GitHub creates go out at least 1s apart; token and list calls retry 5xx inline. Response bodies are never logged.
- **Labels.** Providers with labels get `issue_label` plus the request's labels.
- **Circuit breaker.** `issue_breaker_failures` provider failures in a row (5xx, timeouts, token or network errors) open that provider's circuit: the writer claims none of its rows for `issue_breaker_cooldown`, then lets one row through as a probe. A failed probe reopens the circuit; any successful call closes it. A permanent refusal of one row means the provider answered, so it counts as a success: it ends a failure streak and a probe answered that way closes the circuit. Rate limits and shutdown do not count either way. The circuit is per replica and other providers carry on.
- Only the leader runs the writer; the row lease above still keeps a brief overlap during a leader handover safe.

| Metric | Labels |
| --- | --- |
| `autosre_issues_created_total` | `provider` |
| `autosre_issues_recovered_total` | `provider` (adopted by marker instead of created) |
| `autosre_issues_failed_total` | `provider` (given up on after a permanent error or `issue_max_attempts`) |
| `autosre_issues_errors_total` | `stage` (`claim`, `token`, `search`, `create`, `record`, `provider`) |
| `autosre_issues_pending` | - (gauge, read from the database after each pass) |
| `autosre_issues_breaker_state` | `provider` (gauge on this replica: 0 closed, 1 open, 2 half-open) |
| `autosre_issues_breaker_trips_total` | `provider` |

Migration `0005` converted the `issues` table from one row per incident to this shape. Rows already created keep their GitHub number as `external_id`, alert rows still pending are marked `failed` with stage `retired`, each incident gets its existing `inc-` ref, incidents that never had an issue get a fresh `inc-<16 hex>`, and `incidents.ref` becomes `NOT NULL`. Every statement is guarded, so re-running `0005` is a no-op. The old `repo`, `number`, `fired` and `skip_reason` columns remain as history and are no longer written.

### Issue poller

The leader runs the issue poller, which, each `issue_poll_interval`:

1. **Reads issue states.** It claims up to 50 created issues whose provider can report status (`provider.StatusReader`; GitHub does) and is not rate limited, least recently polled first, stamping `issues.polled_at` as it claims with `FOR UPDATE SKIP LOCKED` so an old and new leader overlapping during a handover split the rows and no issue is read twice within half an interval. It follows open issues until their incident is `closed`, and closed ones while their incident is still `will_fix`, so a reopen before the incident is fixed is seen. GitHub reads `GET /repos/{owner}/{repo}/issues/{number}` with the writer's installation token, retries 5xx, and shares the writer's rate-limit gate: once GitHub rate limits, neither the writer nor the poller sends anything until it lifts, and the rest of that pass's rows for the provider are skipped. The poller reads at most 50 issues a pass: at the default `5m` that is 600 an hour, and at the `2m` minimum 1500, of the installation's 5000 an hour shared with the writer.
2. **Records closes.** A close sets `issues.closed_at` (GitHub's `closed_at`) and `close_reason` (`completed`, `not_planned`, ...); a reopen clears both. An issue reopened and closed again between two passes is never seen open, so a close later than the recorded `closed_at` replaces it and its reason; this lets the close count for the incident's current `will_fix` cycle. A response whose `state` is neither `open` nor `closed` is a read error, retried on a later pass. An issue GitHub answers `410 Gone` with the message that it was deleted is recorded closed with reason `deleted`, since it can never be closed otherwise. Any other `410` (GitHub also answers `410` when a repo has issues disabled) and a `404` (issue moved, repo renamed or the App lost access) are read errors: nothing is recorded, the issue is read again on a later pass, and each failure counts in `autosre_issue_poller_errors_total{stage="poll"}` and logs a warning with the HTTP status. A close made by autosre's own App (`closed_by` is `<app-slug>[bot]`, the slug read from `GET /app` and cached after the first success; a `401` there rejects the App JWT and leaves the installation token cached) is ignored and counted: only someone else closing an issue counts.
3. **Moves `will_fix` to `fixed`** as `autosre` (class `system`, reason `every issue raised from it is closed`) once none of its issues is `pending`, `held`, `failed` or still open, and at least one was closed at or after the incident last entered `will_fix` (`issues.closed_at >= incidents.triage_at`); `cancelled` and `skipped` issues do not count. Issues closed in an earlier fix cycle only count as not open, so an incident that refired, went back to `investigating` and was accepted again stays `will_fix` until an issue of the new cycle (a new one, or an old one reopened) is closed. A `failed` issue was meant to be raised, so it leaves the incident for a person to settle.
4. **Moves `fixed` to `closed`** as `autosre` (reason `fixed and the alert stayed resolved past the cooldown`) once the alert has been resolved and the incident `fixed` for `incident_cooldown`, timed from the later of `resolved_at` and the move to `fixed` (`GREATEST(resolved_at, triage_at)`), by the database clock, so a fix made after the resolve still waits out the cooldown.

Both moves go through the triage path: the alert's fingerprint lock, then the incident's row lock, then the condition is checked again under those locks (so an issue submitted, reopened or a refire processed meanwhile stops the move) and the move and its `incident_events` row are written in one transaction. Without a provider the poller only makes the `fixed` to `closed` move, for incidents a person set `fixed`.

| Metric | Labels |
| --- | --- |
| `autosre_issue_poller_polls_total` | `provider` |
| `autosre_issue_poller_closes_total` | `provider` |
| `autosre_issue_poller_reopens_total` | `provider` |
| `autosre_issue_poller_ignored_total` | `provider` (closes made by autosre's own App) |
| `autosre_issue_poller_errors_total` | `stage` (`poll`, `record`, `fix`, `close`) |
| `autosre_issue_poller_transitions_total` | `to` (`fixed`, `closed`) |

### Adding a provider

1. Implement `provider.Provider` (`internal/issue/provider`) in a package under `internal/issue/provider/<name>`: `Name`, `Capabilities` (labels; private if every target is private; `MaxBody`, the body cap in characters, 0 for none), `ValidTarget` (check and canonicalise a path), `Create`, `FindByMarker` (find an issue holding `provider.Marker(ref)` created since a time) and `BlockedFor`. Keep rate limiting and pacing inside the provider and return `*provider.Error` with `RetryAfter` for rate limits and `Permanent` for requests that cannot succeed.
2. Providers get the finished, sanitised markdown. They may convert it to their own format but must not add caller text to it or bypass the scrub.
3. Add its config and register it in `newProviders` in `cmd/autosre/main.go`; list its targets under its name in `issue_allowed_repos` (and `issue_private_repos`).
4. To let the [issue poller](#issue-poller) follow its issues, also implement `provider.StatusReader` (`IssueStatus`: closed or not, when, the provider's reason, and whether autosre's own credentials made the close). Without it the provider's incidents are only ever set `fixed` by a person.
5. Test it against an `httptest` server like `provider/github`; `providertest.Fake` stands in for providers in writer, poller and API tests.

## Wiki

`autosre wiki --config <file>` serves a web UI from the same image, as its own Deployment: incident and issue pages, plus forms to triage an incident and draft an issue for it, and the investigation agent's queue with forms for approvers to reorder it. It is stateless and holds no database, Vault or GitHub credentials: every page is one call to the autosre API (a run page two), and every form one write followed by that page, with the wiki's [delegate](#delegates) token. autosre decides every write; the wiki only hides moves the state table never allows a person. It uses `listen_addr`, `log_*`, `shutdown_*` and the `wiki_*` keys from [Configure](#configure); the other keys keep their defaults and are not used.

```
AUTOSRE_WIKI_API_URL=http://autosre.autosre.svc:8080 \
AUTOSRE_WIKI_API_TOKEN_FILE=/var/run/secrets/autosre/wiki-token \
AUTOSRE_WIKI_CSRF_KEY_FILE=/var/run/secrets/autosre/wiki-csrf-key \
  ./bin/autosre wiki
```

| Route | Shows |
| --- | --- |
| `GET /` | redirects to `/incidents` |
| `GET /incidents` | incident list newest first, with search (`q`), `label` (`name=value`), `alert_status`, `open` and triage `state` filters, 50 a page; empty fields are dropped and the rest passed to `GET /api/v1/incidents` |
| `GET /incidents/{ref}` | one incident: alert and triage state, reason, the triage form, suggested issue target and summary, investigation recommendations, findings (evidence as text) and runs (each linked to its session output when it saved any, else marked "no session output saved"), its issues (linked to GitHub when created), the issue draft form, links to other incidents, the timeline, labels and annotations |
| `GET /incidents/{ref}/runs/{run_id}` | one run's saved LLM sessions, read from `GET /api/v1/incidents/{ref}/runs/{run_id}/transcript` (only when the incident detail says the run has a transcript; a run the incident does not have is `404`): the run's status and investigator, then per session its model, stop reason, cost, turns, durations, tokens and `truncated` / redaction badges, the prompt folded in a `<details>`, the output, the structured output (indented when it is JSON; left as it came when it nests past 64 levels, or once the run's indented structured output would pass 4 MiB across its sessions) and the error, each as escaped preformatted text. The wiki builds at most two run pages and downloads at once; past that it answers `503` with `Retry-After: 5` and a page that retries itself |
| `GET /incidents/{ref}/runs/{run_id}/transcript.txt` | the same sessions as a plain-text download (`Content-Type: text/plain; charset=utf-8`, `Content-Disposition: attachment; filename="autosre-<ref>-<run_id>.txt"`), streamed a section at a time, with the same structured-output limits and the same shared limit of two at once; `404` when the run saved none |
| `POST /incidents/{ref}/triage` | `POST /api/v1/incidents/{ref}/triage` from the triage form, then `303` back to the incident |
| `POST /incidents/{ref}/issues` | `POST /api/v1/issues` from the draft form, then `303` back to the incident |
| `GET /issues` | issue list with `state`, `incident`, `provider` and `closed` filters; explains when autosre has no provider and so no issue list |
| `GET /queue` | the [agent queue](#agent-queue-api) from `GET /api/v1/agent/queue`: incidents waiting for an automatic investigation in the order they start (alertname, severity, how long each has waited, whether an approver pinned it; a note when the API truncated the list), the open runs (status, `Job starting` until the controller creates the Job, then `Job running` with its name, linking the incident's investigation section `/incidents/{ref}#investigation`) and the runs that finished in the last day with their error; when autosre runs no agent (API `404`) it says the investigation agent is not enabled |
| `POST /queue/move` | `POST /api/v1/agent/queue/moves` from a waiting row's form, then `303` back to the queue |
| `GET /static/style.css`, `GET /static/theme.js`, `GET /static/wiki.js`, `GET /static/vendor/bootstrap-5.3.9.min.css`, `GET /static/vendor/bootstrap-5.3.9.bundle.min.js` | the embedded stylesheets, the colour-mode script, the wiki's own script and Bootstrap's script bundle; pages link each with `?v=<content hash>`, and a request carrying the current hash is cached `public, max-age=31536000, immutable`. Bootstrap's CSS and JS bundle are vendored byte-for-byte from the same pinned tarball by `make vendor-bootstrap` (tarball sha256, and the extracted files' sha256 pinned in the tests) with its MIT licence, plus the MIT licence of the Popper 2.11.8 the bundle embeds; any other `/static/` path is `404` |
| `GET /healthz`, `GET /readyz`, `GET /metrics` | as for `serve`; readiness does not call the API, so a busy autosre shows the busy page rather than taking the wiki out of the Service |

`make vendor-bootstrap` fetches the tarball from the public npm registry; set `NPM_REGISTRY` to fetch it through a mirror instead, e.g. `make vendor-bootstrap NPM_REGISTRY=https://npm-mirror.example.com`. The target uses `NPM_REGISTRY` if set, else npm's own `npm_config_registry` / `NPM_CONFIG_REGISTRY` environment variable, else the public registry, so a CI runner that already points npm at a mirror through the environment uses it too (an `.npmrc` is not read). The sha256 check applies whichever registry serves it.

- **Identity.** oauth2-proxy in front of the wiki runs with `--pass-authorization-header`, which sends the user's ID token upstream as `Authorization: Bearer <id_token>`. The wiki forwards it as `X-Autosre-User-Token` next to its own `Authorization: Bearer <delegate token>`. A request with no ID token gets `401` and no API call. The wiki does not verify the token itself; autosre verifies it on every call, reads included (see [Delegates](#delegates)), so the delegate token alone reads nothing and a reader must hold a valid ID token for a user in `oidc_user_group`. oauth2-proxy must request the `offline_access` scope, and the issuer must grant it (in Authentik, add the offline_access scope mapping to the provider), so it holds a refresh token, and run with `--cookie-refresh` shorter than the ID token lifetime, so it refreshes the token before autosre sees it expire.
- **Triage.** The form offers one button per state a person may set from the current state, by the [state table](#triage-api); `will_fix`, `wont_fix`, `fixed` and reopening `wont_fix` are marked for approvers, since the wiki cannot see the right and autosre refuses others with `403`. It sends `state`, `reason`, `expected_state` (the state the page showed, so a move made meanwhile is refused with `409`) and, for `duplicate` only, `duplicate_of`. Before calling the API the wiki checks the state names, that `needs_info`, `wont_fix` and `duplicate` have a reason, the reason's length (`2000`) and characters, and that `duplicate_of` is another `inc-` ref given only with `duplicate`; it turns the CRLF browsers send into LF. The incident's held issues are listed beside the form: `will_fix` releases them, `wont_fix` or `duplicate` cancels them; when the incident has more issues than the detail read lists, the page says so and links `/issues?incident=<ref>&state=held`.
- **Issue drafts.** While the incident is `new`, `investigating`, `needs_info` or `will_fix`, a form prefilled with the rule's suggested target and summary submits a `bug` or `feat` for it (`incident_ref` is always the page's incident). Only the chosen kind's fields are sent; list fields take one item per line. The wiki checks the kind, that the target parses as `provider:path`, the title (one line, at most 120 characters), severity, and the length limits; autosre checks the allowlist, required fields and the scrub. Each rendered form carries a random `idempotency_key` (`wiki-<32 hex>`), kept when the page is shown again after an error, so submitting twice or retrying after a timeout files one issue; after a `409` the form gets a fresh key. An issue for an incident that is not `will_fix` is stored `held` ([will_fix gate](#will_fix-gate)). Labels and evidence are not offered yet.
- **Results.** Success redirects (`303`) to the incident with a flash rebuilt from query parameters (`done`, `to`, `changed`, `released`, `cancelled`, `issue`, `again`). A triage flash is shown only when `to` is the incident's triage state as just read, and an issue flash only when the issue is listed on the incident (its state is taken from that listing), so a crafted link cannot put arbitrary text on the page or claim a move or issue the incident does not show; the counts and `changed`/`again` are still taken from the link. A failed action shows the incident again with the form refilled and a banner: API `400` and `422` (with each field's message; `422` explains the public-target scrub) keep their status, `403` says the account may not do that, `409` says the incident changed or the move conflicts, an issue `404` says autosre has no issue provider, `503` says to try again (naming the identity provider when that is the cause), a timeout is `504` and anything else `502`, the last two warning that the change may have been made. If reading the incident back after a form post gets an API `503`, the busy or unavailable page links back to the incident instead of refreshing itself, which would fetch the form's URL. API `401` gives the sign-in page and a triage `404` the not-found page, as for reads.
- **Agent queue.** When the queue read says `can_reorder` (a human approver), each waiting row carries one form with the CSRF token, the queue `version` the page showed as `expected_version`, the row's `ref`, and submit buttons: `Top` and `Up` send `before` as the first and the previous ref (not on the first row), `Down` the ref after the next, or an empty `before` (last) from the last but one row (not on the last row, nor on the last but one when the list is truncated, as last would pass incidents the page does not show), and `Unpin` (pinned rows only) sends `unpin`. Each button has an `aria-label` naming the incident and the move, so the forms work from the keyboard and without JavaScript. With JavaScript, an approver looking at two or more waiting incidents also gets drag and drop: the page loads `queue.js` (only then, deferred, under the same CSP) and a note, which the script unhides and links to the list by `aria-describedby`, that the buttons make the same moves. Each row gets a drag handle (`⠇`); only the handle starts a drag, so the row's text stays selectable. Dropping a row above another sends that row's ref as `before`, below the last row an empty `before` (not when the list is truncated), and dropping it where it was sends nothing; the move goes through the same `POST /queue/move`, from a hidden form with the page's CSRF token and `expected_version`, so it is checked and answered exactly like a button. The buttons stay for the keyboard and touch screens. The drop logic's unit tests run outside `go test`: `node --test internal/wiki/static/_queue.test.js` (the leading `_` keeps the file out of the embedded assets). The wiki checks the refs, the version and that exactly one move was pressed, then calls the API, which decides who may reorder; others see the queue without forms. Success redirects (`303`) to `/queue?done=move|unpin&ref=<ref>` (`&changed=1` when the queue changed), whose flash is shown only when the queue just read bears it out (the ref is waiting, pinned after a move and unpinned after an unpin). API `409` (the queue moved on) shows the fresh queue with `The queue changed since you loaded it; nothing was moved.` and status `409`; `403` is an error page saying only an approver may reorder; `404` the agent-not-enabled page; `400` passes the API's message; `503` says nothing was moved; a timeout (`504`) or anything else (`502`) warns the move may have been made; every one links back to the queue. Alert names, severities and run errors are untrusted label text: escaped and wrapped in `<bdi>`, so bidirectional controls cannot reorder the text around them.
- **CSRF.** Every form carries a token `<expiry>.<HMAC-SHA256>` signed with `wiki_csrf_key_file` over the expiry and the ID token's `sub`, valid for 4 hours. A POST is refused with `403` and no API call when Go's `http.CrossOriginProtection` rejects it (`Sec-Fetch-Site` other than `same-origin` or `none`, or, without it, an `Origin` whose host is not the request's `Host`), when the ID token has no `sub`, or when the token is missing, signed for another user or key, or expired. The wiki reads `sub` without verifying the ID token; autosre verifies it on the write that follows, so a forged `sub` only binds a form to a token autosre refuses. No cookie is set: oauth2-proxy's session cookie is the only one, and the token is stateless, so any replica checks any form. oauth2-proxy must pass the `Host` header through (its default).
- **Errors.** API `503` with `Retry-After` (a read that timed out) becomes a `503` busy page that passes it on (capped at 60 s) and refreshes itself; API `503` for an unreachable identity provider becomes a `503` page saying so, and any other API `503` a `503` unavailable page, both refreshing every 30 s; a call past `wiki_api_timeout` is `504`; API `401` (an expired or invalid ID token, or a wrong delegate token; autosre does not say which) is a `401` with a link to `/oauth2/sign_out?rd=/`, which clears the oauth2-proxy session so the user signs in afresh, logged as a warning; `403` (a user outside `oidc_user_group`, or one whose name is reserved or matches a static actor) says autosre does not permit the account, with the API's message; `404` and `400` (with the API's message) pass through; anything else is `502`. Redirects from the API are not followed, so the user token never leaves for another host.
- **Pages.** Server-side `html/template` with templates, CSS and script embedded; no inline script, no external assets. Navigation is a left sidebar on screens at least 768px wide; narrower screens get a top bar whose toggler opens the same sidebar as a Bootstrap offcanvas, and without JavaScript the toggler is a link to `#sidebar`, which opens it by CSS `:target`. Pages follow the OS light/dark setting by default; a Light/Dark/Auto toggle in the sidebar overrides it and is remembered in `localStorage`. `theme.js` loads synchronously in `<head>` before the stylesheets and sets Bootstrap's `data-bs-theme` on `<html>` before the first paint, so there is no flash of the wrong theme; without JavaScript pages stay light and the toggle stays hidden. The only scripts are `theme.js`, the vendored Bootstrap bundle, `wiki.js`, which marks `<html>` with `js` (turning the `:target` fallback off so Bootstrap alone opens and closes the menu) and drops a leftover `#sidebar` from the URL, and `queue.js`, loaded only on the queue page for an approver with two or more waiting incidents (see Agent queue above); session text from a model is shown only as auto-escaped text in `<pre>` with `white-space: pre-wrap`, never as HTML, Markdown or links, and invisible or bidi-reordering characters are shown as `\u{XXXX}` on the page and in the download; forms are plain `POST`s to the wiki itself (other non-GET requests get `405`), bounded to 640 KiB (an issue draft with every field at its limit in four-byte characters, percent-encoded, fits). Every response carries `Content-Security-Policy: default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; form-action 'self'; base-uri 'none'; frame-ancestors 'none'`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: same-origin` (so browsers without `Sec-Fetch-Site` still send a real `Origin` on a form post; nothing leaves for other sites) and `Cache-Control: no-store` (static assets requested at their current version are cached instead). `data:` images are allowed for the inline SVGs in Bootstrap's CSS; `script-src 'self'` admits only the wiki's own script files, never inline script or `eval`.

| Metric | Labels |
| --- | --- |
| `autosre_wiki_api_calls_total` | `page` (`incidents`, `incident`, `run`, `transcript`, `issues`, `queue`, `triage`, `issue`, `queue_move`), `outcome` (`ok`, `busy`, `idp_unavailable`, `timeout`, `unauthorized`, `forbidden`, `not_found`, `invalid`, `conflict`, `error`) |
| `autosre_wiki_forms_rejected_total` | `reason` (`cross_origin`, `missing`, `invalid`, `expired`, `no_subject`); forms refused before any API call |

## Leader election

Webhook intake, the incident processor, the triage and issue APIs, probes and metrics run on every replica. The Alertmanager poller, the issue writer and the issue poller run only on the replica holding a `coordination.k8s.io` Lease (client-go `leaderelection`: 15s lease, 10s renew deadline, 2s retry). The leader cancels its leader-only tasks 10s (the renew deadline) after its last successful renew was sent, even if the API server hangs rather than failing, then waits for them, releases the Lease and campaigns again. It keeps renewing while the tasks stop and only releases once they have returned, so if the API server recovers a standby cannot start alongside them; a task that ignores its context therefore keeps the Lease. If renewals keep failing, a standby can take the Lease 15s after the last renew, so tasks have 5s to return once cancelled. On shutdown the leader cancels the tasks and releases the Lease at the same time so a standby takes over within a retry period; the old and new leader can overlap while a task is still stopping, and all are idempotent (inbox upserts, fenced writer claims, `SKIP LOCKED` poll claims and conditional records), so this only costs a duplicate poll.

Leader-only work is registered in `cmd/autosre/main.go` with `elector.Add(name, run)` (`alertmanager-poller`, `issue-poller`, `issue-writer`), where `run` loops until its context is cancelled; it is started on every acquisition and cancelled and awaited on every loss, and must return within 5s of cancellation. The issue poller may spend up to 3s recording an issue state already read. The issue writer is the exception: it may spend up to 10s recording the outcome of a provider call already in flight. That is safe because each row is claimed under its own Postgres lease token and every write is fenced on it, so a new leader's writer cannot take the same row.

The Deployment's service account needs, in its own namespace:

```yaml
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: autosre-leader-election
rules:
  - apiGroups: ["coordination.k8s.io"]
    resources: ["leases"]
    verbs: ["create"]
  - apiGroups: ["coordination.k8s.io"]
    resources: ["leases"]
    resourceNames: ["autosre"]
    verbs: ["get", "update"]
```

(`resourceNames` must match `leader_election_lease`; `create` cannot be scoped by name) bound with a RoleBinding, plus `AUTOSRE_POD_NAME` from `fieldRef: metadata.name`. The service account token must be mounted (the default), which also supplies the namespace.

| Metric | Labels |
| --- | --- |
| `autosre_leader` | - (gauge: 1 while this replica runs the leader-only tasks; always 1 with election off) |
| `autosre_leader_acquired_total` | - (times this replica became leader) |
| `autosre_leader_lost_total` | - (times it stopped leading while still running, such as a failed renewal) |

Exactly one replica should report `autosre_leader 1`; alert on `sum(autosre_leader) != 1`. `autosre_incidents_active{triage_state}` (not-closed incidents by triage state) and `autosre_incidents_firing` are read from the database by every replica's processor, so aggregate them with `max`, not `sum`. `autosre_issues_pending` is only refreshed by the writer, so read it from the leader: `autosre_issues_pending and on(pod) (autosre_leader == 1)`.

## Schema

`migrations/NNNN_*.sql` are embedded and applied at startup under a Postgres advisory lock, so replicas can start together. Every `CREATE` must be `IF NOT EXISTS`-guarded.

Migration `0010` adds the `storms` table (one not-ended storm per scope and rule), `inbox.deferred_until` and `inbox.storm_id` with partial indexes so a claim reads lapsed holds and unheld rows without scanning held ones (dropping `inbox_unprocessed_idx`, which they supersede), and `incidents.admitted_at` with an index for the window counts. `admitted_at` has no default: incidents from before the migration, and any a replica still on the previous release inserts, have none and are not counted, so the first window after the upgrade may admit up to its limits on top of them. During a rolling deploy a replica still on the previous release ignores `deferred_until` and may process held rows early.

Migration `0015` adds `run_transcripts`, keyed by run and `seq`, with the incident, the scrubbed session text, its outcome and usage, and the redaction count and stored size; rows are written once and never updated.

Migration `0013` adds `investigation_runs` (one row per incident and `run_id`, `error` set exactly when `failed`), `incident_findings` (evidence as `jsonb`, a nullable run) and `incident_recommendations` (one per run), each with the writer's actor, class and delegated `via`/`subject`, and `incident_events.kind` (`triage` by default, so existing rows stay transitions; `run`, `finding` or `recommendation` otherwise).

Migration `0012` adds nullable `via` and `subject` to `incident_events` and `triage_via` and `triage_subject` to `incidents`, each pair set together or not at all; existing rows keep both empty.

Migration `0009` adds `issues.closed_at`, `close_reason` and `polled_at` for the [issue poller](#issue-poller), a check that only a `created` issue has a `closed_at`, and indexes for the poll walk and the close sweep. Existing issues start unpolled and open; the first passes read them. Every statement is guarded, so a re-run is a no-op.

Migration `0008` adds `incident_links` and links every existing incident whose previous incident for the same alert is `closed` as `recurrence_of` it, citing its creation event where it has one; a re-run adds nothing. Existing `duplicate` incidents get no `duplicate_of` link, since none was recorded; repeating `duplicate` with `duplicate_of` adds it.

Migration `0007` adds the `held` and `cancelled` issue states and `issues.triage_event_id`, and sets `issues.incident_id` on API issues from their request's `incident_ref`. Those still `pending` for an incident not in `will_fix` become `held` (their lease is dropped; an in-flight create is adopted by marker after release). It only touches issues with no `incident_id` yet, so a re-run is a no-op. Issues linked to an `iss-` ref, which the API no longer accepts, are left as they are.

Migration `0006` adds the triage columns (existing incidents start `new` as of their `created_at`) and `incident_events`, with a creation event for every incident. Incidents a later one already superseded under the old cooldown rule are set `closed` by `autosre` with an event, the `incidents_one_open` index is replaced by `incidents_one_active` (one not-`closed` incident per fingerprint), and refires from then on attach to that incident.

## Release

`make patch|minor|major` on an up-to-date `main` creates the GitHub release and pushes the tag; the `release` workflow builds `ghcr.io/iuclabs/autosre:<tag>` with ko and moves `latest`.
