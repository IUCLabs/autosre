// Package config loads autosre configuration from a YAML file with
// environment overrides.
package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"gopkg.in/yaml.v3"

	"github.com/IUCLabs/autosre/internal/agentjob"
	"github.com/IUCLabs/autosre/internal/auth"
	"github.com/IUCLabs/autosre/internal/incident"
	"github.com/IUCLabs/autosre/internal/issue/provider"
	"github.com/IUCLabs/autosre/internal/issue/provider/github"
	"github.com/IUCLabs/autosre/internal/leader"
	"github.com/IUCLabs/autosre/internal/llm"
)

// EnvPrefix namespaces every autosre environment variable, including the
// database ones golib's pg.DSNFromEnv reads (AUTOSRE_DATABASE_URL, AUTOSRE_DBHOST, ...).
const EnvPrefix = "AUTOSRE_"

// Config is the fully resolved configuration. Database credentials are not
// part of it: they come from the environment only, so they never sit in a
// ConfigMap.
type Config struct {
	ListenAddr      string        `yaml:"listen_addr"`
	LogLevel        string        `yaml:"log_level"`
	LogFormat       string        `yaml:"log_format"`
	ShutdownDelay   time.Duration `yaml:"shutdown_delay"`
	ShutdownTimeout time.Duration `yaml:"shutdown_timeout"`

	// WebhookToken is the Alertmanager webhook bearer token; env only, empty disables the webhook.
	WebhookToken        string        `yaml:"-"`
	WebhookMaxBodyBytes int64         `yaml:"webhook_max_body_bytes"`
	AlertmanagerURLs    []string      `yaml:"alertmanager_urls"`
	PollInterval        time.Duration `yaml:"poll_interval"`
	PollTimeout         time.Duration `yaml:"poll_timeout"`
	PollReceiver        string        `yaml:"poll_receiver"`

	// IncidentCooldown is how long a fixed incident's alert must stay resolved before autosre closes it; 0 closes it at the next poll.
	IncidentCooldown time.Duration `yaml:"incident_cooldown"`
	IncidentInterval time.Duration `yaml:"incident_interval"`
	// StormWindow, StormRuleLimit and StormGlobalLimit cap new incidents per alertname and overall within the window.
	StormWindow      time.Duration `yaml:"storm_window"`
	StormRuleLimit   int           `yaml:"storm_rule_limit"`
	StormGlobalLimit int           `yaml:"storm_global_limit"`
	// GroupEnabled turns on incident grouping; group_rules[alertname] beats the sre_group_by annotation, which beats all labels but GroupIgnoreLabels.
	GroupEnabled      bool                          `yaml:"group_enabled"`
	GroupIgnoreLabels []string                      `yaml:"group_ignore_labels"`
	GroupRules        map[string]incident.GroupRule `yaml:"group_rules"`
	GroupJoinWindow   time.Duration                 `yaml:"group_join_window"`
	GroupMaxSize      int                           `yaml:"group_max_size"`
	GroupSettle       time.Duration                 `yaml:"group_settle"`

	// GitHubAppID (app or client ID) enables the issue writer; the installation and a private key must then be set too.
	GitHubAppID          string `yaml:"github_app_id"`
	GitHubInstallationID int64  `yaml:"github_installation_id"`
	GitHubPrivateKeyFile string `yaml:"github_private_key_file"`
	// GitHubPrivateKey is the PEM key itself; env only, an alternative to the file.
	GitHubPrivateKey string        `yaml:"-"`
	GitHubAPIURL     string        `yaml:"github_api_url"`
	GitHubTimeout    time.Duration `yaml:"github_timeout"`
	IssueLabel       string        `yaml:"issue_label"`
	IssueInterval    time.Duration `yaml:"issue_interval"`
	// IssuePollInterval is how often the issue poller reads issue states and moves incidents to fixed or closed.
	IssuePollInterval time.Duration `yaml:"issue_poll_interval"`
	// IssueMaxAttempts caps how often the writer tries a row before failing it; rate-limit waits do not count.
	IssueMaxAttempts int `yaml:"issue_max_attempts"`
	// IssueBreakerFailures provider failures in a row open its circuit for IssueBreakerCooldown.
	IssueBreakerFailures int           `yaml:"issue_breaker_failures"`
	IssueBreakerCooldown time.Duration `yaml:"issue_breaker_cooldown"`
	// IssueAllowedRepos and IssuePrivateRepos are keyed by provider name; private targets take evidence and skip the public scrub.
	IssueAllowedRepos map[string][]string `yaml:"issue_allowed_repos"`
	IssuePrivateRepos map[string][]string `yaml:"issue_private_repos"`
	// IssueAPILabels are the labels API callers may ask for.
	IssueAPILabels []string `yaml:"issue_api_labels"`
	// APIToken is the legacy API bearer token, held by the llm actor "api"; env only.
	APIToken string `yaml:"-"`
	// APIActors are the API callers and their actor class; each one's token is AUTOSRE_API_TOKEN_<NAME>, env only.
	APIActors []APIActor `yaml:"api_actors"`
	// APIActorTokens maps actor name to token; env only.
	APIActorTokens map[string]string `yaml:"-"`

	// OIDCIssuerURL enables verifying the user tokens delegates forward; a delegate actor needs it.
	OIDCIssuerURL     string `yaml:"oidc_issuer_url"`
	OIDCAudience      string `yaml:"oidc_audience"`
	OIDCGroupsClaim   string `yaml:"oidc_groups_claim"`
	OIDCUserGroup     string `yaml:"oidc_user_group"`
	OIDCApproverGroup string `yaml:"oidc_approver_group"`
	OIDCCAFile        string `yaml:"oidc_ca_file"`

	// WikiAPIURL is the autosre API the wiki reads from; only `autosre wiki` uses the wiki_* keys.
	WikiAPIURL string `yaml:"wiki_api_url"`
	// WikiAPITokenFile holds the wiki's delegate token; the token itself is never in config or logs.
	WikiAPITokenFile string        `yaml:"wiki_api_token_file"`
	WikiAPITimeout   time.Duration `yaml:"wiki_api_timeout"`
	// WikiCSRFKeyFile holds the key the wiki signs its form tokens with; shared by every wiki replica.
	WikiCSRFKeyFile string `yaml:"wiki_csrf_key_file"`
	// LLMCommand is the headless Claude Code argv; in a pod it runs under `ccproxy key exec --` so autosre never holds the key.
	LLMCommand      []string      `yaml:"llm_command"`
	LLMModel        string        `yaml:"llm_model"`
	LLMTimeout      time.Duration `yaml:"llm_timeout"`
	LLMMaxTurns     int           `yaml:"llm_max_turns"`
	LLMMaxBudgetUSD float64       `yaml:"llm_max_budget_usd"`
	// LLMTools is the --tools value: "default" gives the model Claude Code's built-in tools, "" runs it with none.
	LLMTools string `yaml:"llm_tools"`
	// LeaderElection is auto (a Lease when in-cluster), enabled or disabled.
	LeaderElection          string `yaml:"leader_election"`
	LeaderElectionLease     string `yaml:"leader_election_lease"`
	LeaderElectionNamespace string `yaml:"leader_election_namespace"`
	// PodName is the Lease holder identity, from the downward API; env only, empty uses the hostname.
	PodName string `yaml:"-"`

	// AgentImage enables the leader's agent job controller, which runs one investigation Job per new incident.
	AgentImage          string        `yaml:"agent_image"`
	AgentInterval       time.Duration `yaml:"agent_interval"`
	AgentMaxConcurrent  int           `yaml:"agent_max_concurrent"`
	AgentTimeout        time.Duration `yaml:"agent_timeout"`
	AgentMaxIncidentAge time.Duration `yaml:"agent_max_incident_age"`
	// AgentActor is the llm API actor whose token the agent holds; its runs belong to the controller.
	AgentActor          string `yaml:"agent_actor"`
	AgentServiceAccount string `yaml:"agent_service_account"`
	AgentAPIURL         string `yaml:"agent_api_url"`
	// AgentTokenSecret is the Secret whose token key holds AgentActor's API token.
	AgentTokenSecret   string `yaml:"agent_token_secret"`
	AgentCPURequest    string `yaml:"agent_cpu_request"`
	AgentMemoryRequest string `yaml:"agent_memory_request"`
	AgentCPULimit      string `yaml:"agent_cpu_limit"`
	AgentMemoryLimit   string `yaml:"agent_memory_limit"`
	// AgentPersonaURL is fetched by the agent at start and appended to the model's system prompt; empty means no persona.
	AgentPersonaURL string `yaml:"agent_persona_url"`
	// AgentKubeVaultPath is the Vault kubernetes secrets engine creds path the agent mints its cluster token from; empty means no
	// cluster access.
	AgentKubeVaultPath string `yaml:"agent_kube_vault_path"`
	// AgentKubeNamespace is the namespace the token is minted in; empty means the Job's namespace.
	AgentKubeNamespace string `yaml:"agent_kube_namespace"`
	AgentKubeServer    string `yaml:"agent_kube_server"`
	// AgentKubeClusterWide asks Vault for a ClusterRoleBinding, so the token works in every namespace; false binds it in
	// AgentKubeNamespace only.
	AgentKubeClusterWide bool `yaml:"agent_kube_cluster_wide"`
	// AgentContext is operator-written site context appended to the investigation prompt.
	AgentContext string `yaml:"agent_context"`
	// CCProxy* configure the agent pod's ccproxy: the init container's image and what `ccproxy key exec` logs in with.
	CCProxyImage         string `yaml:"ccproxy_image"`
	CCProxyURL           string `yaml:"ccproxy_url"`
	CCProxyRole          string `yaml:"ccproxy_role"`
	CCProxyOIDCRole      string `yaml:"ccproxy_oidc_role"`
	CCProxyVaultAddr     string `yaml:"ccproxy_vault_addr"`
	CCProxyVaultK8sMount string `yaml:"ccproxy_vault_k8s_mount"`
	CCProxyVaultK8sRole  string `yaml:"ccproxy_vault_k8s_role"`
}

// APIActor is one API caller.
type APIActor struct {
	Name     string `yaml:"name"`
	Class    string `yaml:"class"`
	Approver bool   `yaml:"approver"`
}

// LegacyAPIActor holds AUTOSRE_API_TOKEN; it is an llm so an unnamed token can never approve.
const LegacyAPIActor = "api"

// APITokenEnv is the environment variable holding an actor's token.
func APITokenEnv(name string) string {
	return EnvPrefix + "API_TOKEN_" + strings.ToUpper(strings.ReplaceAll(name, "-", "_"))
}

// APITokens maps every configured token to its actor.
func (c Config) APITokens() map[string]auth.Actor {
	m := map[string]auth.Actor{}
	if c.APIToken != "" {
		m[c.APIToken] = auth.Actor{Name: LegacyAPIActor, Class: auth.ClassLLM}
	}
	for _, a := range c.APIActors {
		if tok := c.APIActorTokens[a.Name]; tok != "" {
			m[tok] = auth.Actor{Name: a.Name, Class: auth.Class(a.Class), Approver: a.Approver}
		}
	}
	return m
}

// OIDCEnabled reports whether delegates may act for people.
func (c Config) OIDCEnabled() bool { return c.OIDCIssuerURL != "" }

// IssuesEnabled reports whether the GitHub issue writer runs.
func (c Config) IssuesEnabled() bool { return c.GitHubAppID != "" }

// minWebhookTokenLen rejects guessable tokens; the issue API token uses it too.
const minWebhookTokenLen = 16

// minDuration catches unit typos such as 30ns or 30ms meant as seconds.
const minDuration = time.Second

// minIssuePollInterval keeps each replica's issue reads, up to 50 a pass, at most 1500 an hour, so two replicas stay
// within GitHub's 5000 until leader election gates the poller to one.
const minIssuePollInterval = 2 * time.Minute

// Default returns the configuration used when neither file nor environment
// sets a field.
func Default() Config {
	return Config{
		ListenAddr:      ":8080",
		LogLevel:        "info",
		LogFormat:       "json",
		ShutdownDelay:   5 * time.Second,
		ShutdownTimeout: 30 * time.Second,

		WebhookMaxBodyBytes: 4 << 20,
		PollInterval:        time.Minute,
		PollTimeout:         10 * time.Second,

		IncidentInterval: 10 * time.Second,
		IncidentCooldown: time.Hour,
		StormWindow:      10 * time.Minute,
		StormRuleLimit:   5,
		StormGlobalLimit: 20,

		GroupIgnoreLabels: slices.Clone(incident.DefaultGroupIgnoreLabels),
		GroupJoinWindow:   24 * time.Hour,
		GroupMaxSize:      100,
		GroupSettle:       2 * time.Minute,

		GitHubAPIURL:      "https://api.github.com",
		GitHubTimeout:     10 * time.Second,
		IssueAllowedRepos: map[string][]string{"github": {"IUCLabs/argocd-apps"}},
		IssueLabel:        "sre-incident",
		IssueInterval:     30 * time.Second,
		IssuePollInterval: 5 * time.Minute,
		IssueMaxAttempts:  20,

		IssueBreakerFailures: 5,
		IssueBreakerCooldown: 5 * time.Minute,

		OIDCGroupsClaim: "ak_groups",

		WikiAPITimeout:      10 * time.Second,
		LLMCommand:          slices.Clone(llm.DefaultCommand),
		LLMTimeout:          5 * time.Minute,
		LLMTools:            "default",
		LeaderElection:      leader.ModeAuto,
		LeaderElectionLease: "autosre",

		AgentInterval:        30 * time.Second,
		AgentMaxConcurrent:   3,
		AgentTimeout:         15 * time.Minute,
		AgentMaxIncidentAge:  24 * time.Hour,
		AgentActor:           "autosre-agent",
		AgentServiceAccount:  "autosre-agent",
		AgentCPURequest:      "250m",
		AgentMemoryRequest:   "512Mi",
		AgentCPULimit:        "1",
		AgentMemoryLimit:     "1Gi",
		AgentKubeServer:      "https://kubernetes.default.svc",
		AgentKubeClusterWide: true,
		CCProxyOIDCRole:      "ccproxy",
		CCProxyVaultK8sMount: "kubernetes",
		CCProxyVaultK8sRole:  "autosre-agent",
	}
}

// Load reads path (skipped when empty), then applies environment overrides
// from lookup, then validates. lookup is os.LookupEnv outside tests.
func Load(path string, lookup func(string) (string, bool)) (Config, error) {
	cfg := Default()
	if path != "" {
		b, err := os.ReadFile(path)
		if err != nil {
			return Config{}, fmt.Errorf("read config: %w", err)
		}
		if err := decode(b, &cfg); err != nil {
			return Config{}, fmt.Errorf("parse config %s: %w", path, err)
		}
		cfg.LLMTools = strings.TrimSpace(cfg.LLMTools)
	}
	if err := applyEnv(&cfg, lookup); err != nil {
		return Config{}, err
	}
	if err := cfg.Validate(); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

// decode rejects unknown keys so a typo in the ConfigMap fails startup
// instead of being silently ignored.
func decode(b []byte, cfg *Config) error {
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true)
	// yaml merges into a non-nil map, so a file's allowlist would keep the default entries.
	allowed := cfg.IssueAllowedRepos
	cfg.IssueAllowedRepos = nil
	if err := dec.Decode(cfg); err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	if cfg.IssueAllowedRepos == nil {
		cfg.IssueAllowedRepos = allowed
	}
	return nil
}

func applyEnv(cfg *Config, lookup func(string) (string, bool)) error {
	if v, ok := lookup(EnvPrefix + "LISTEN_ADDR"); ok && v != "" {
		cfg.ListenAddr = v
	}
	if v, ok := lookup(EnvPrefix + "LOG_LEVEL"); ok && v != "" {
		cfg.LogLevel = v
	}
	if v, ok := lookup(EnvPrefix + "LOG_FORMAT"); ok && v != "" {
		cfg.LogFormat = v
	}
	if v, ok := lookup(EnvPrefix + "WEBHOOK_TOKEN"); ok {
		cfg.WebhookToken = strings.TrimSpace(v)
	}
	if v, ok := lookup(EnvPrefix + "WEBHOOK_MAX_BODY_BYTES"); ok && v != "" {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil {
			return fmt.Errorf("invalid %sWEBHOOK_MAX_BODY_BYTES: %w", EnvPrefix, err)
		}
		cfg.WebhookMaxBodyBytes = n
	}
	if v, ok := lookup(EnvPrefix + "ALERTMANAGER_URLS"); ok && v != "" {
		cfg.AlertmanagerURLs = nil
		for _, u := range strings.Split(v, ",") {
			if u = strings.TrimSpace(u); u != "" {
				cfg.AlertmanagerURLs = append(cfg.AlertmanagerURLs, u)
			}
		}
	}
	if v, ok := lookup(EnvPrefix + "POLL_RECEIVER"); ok && v != "" {
		cfg.PollReceiver = v
	}
	for name, dst := range map[string]*string{
		"LEADER_ELECTION":           &cfg.LeaderElection,
		"LEADER_ELECTION_LEASE":     &cfg.LeaderElectionLease,
		"LEADER_ELECTION_NAMESPACE": &cfg.LeaderElectionNamespace,
		"POD_NAME":                  &cfg.PodName,
	} {
		if v, ok := lookup(EnvPrefix + name); ok && v != "" {
			*dst = strings.TrimSpace(v)
		}
	}
	if err := applyIssueEnv(cfg, lookup); err != nil {
		return err
	}
	if err := applyLLMEnv(cfg, lookup); err != nil {
		return err
	}
	if err := applyAgentEnv(cfg, lookup); err != nil {
		return err
	}
	if err := applyGroupEnv(cfg, lookup); err != nil {
		return err
	}
	for name, dst := range map[string]*int{
		"STORM_RULE_LIMIT":       &cfg.StormRuleLimit,
		"STORM_GLOBAL_LIMIT":     &cfg.StormGlobalLimit,
		"ISSUE_BREAKER_FAILURES": &cfg.IssueBreakerFailures,
	} {
		if err := envInt(lookup, name, dst); err != nil {
			return err
		}
	}
	for name, dst := range map[string]*string{
		"OIDC_ISSUER_URL":     &cfg.OIDCIssuerURL,
		"OIDC_AUDIENCE":       &cfg.OIDCAudience,
		"OIDC_GROUPS_CLAIM":   &cfg.OIDCGroupsClaim,
		"OIDC_USER_GROUP":     &cfg.OIDCUserGroup,
		"OIDC_APPROVER_GROUP": &cfg.OIDCApproverGroup,
		"OIDC_CA_FILE":        &cfg.OIDCCAFile,
		"WIKI_API_URL":        &cfg.WikiAPIURL,
		"WIKI_API_TOKEN_FILE": &cfg.WikiAPITokenFile,
		"WIKI_CSRF_KEY_FILE":  &cfg.WikiCSRFKeyFile,
	} {
		if v, ok := lookup(EnvPrefix + name); ok && v != "" {
			*dst = strings.TrimSpace(v)
		}
	}
	for name, dst := range map[string]*time.Duration{
		"GITHUB_TIMEOUT":         &cfg.GitHubTimeout,
		"INCIDENT_COOLDOWN":      &cfg.IncidentCooldown,
		"INCIDENT_INTERVAL":      &cfg.IncidentInterval,
		"ISSUE_BREAKER_COOLDOWN": &cfg.IssueBreakerCooldown,
		"ISSUE_INTERVAL":         &cfg.IssueInterval,
		"ISSUE_POLL_INTERVAL":    &cfg.IssuePollInterval,
		"POLL_INTERVAL":          &cfg.PollInterval,
		"POLL_TIMEOUT":           &cfg.PollTimeout,
		"SHUTDOWN_DELAY":         &cfg.ShutdownDelay,
		"SHUTDOWN_TIMEOUT":       &cfg.ShutdownTimeout,
		"STORM_WINDOW":           &cfg.StormWindow,
		"WIKI_API_TIMEOUT":       &cfg.WikiAPITimeout,
	} {
		if err := envDuration(lookup, name, dst); err != nil {
			return err
		}
	}
	return nil
}

// applyLLMEnv reads AUTOSRE_LLM_COMMAND as a JSON array, since arguments may hold spaces or commas.
func applyLLMEnv(cfg *Config, lookup func(string) (string, bool)) error {
	if v, ok := lookup(EnvPrefix + "LLM_COMMAND"); ok && strings.TrimSpace(v) != "" {
		var argv []string
		if err := json.Unmarshal([]byte(v), &argv); err != nil {
			return fmt.Errorf("invalid %sLLM_COMMAND: want a JSON array of strings: %w", EnvPrefix, err)
		}
		cfg.LLMCommand = argv
	}
	if v, ok := lookup(EnvPrefix + "LLM_MODEL"); ok && strings.TrimSpace(v) != "" {
		cfg.LLMModel = strings.TrimSpace(v)
	}
	if v, ok := lookup(EnvPrefix + "LLM_MAX_BUDGET_USD"); ok && strings.TrimSpace(v) != "" {
		f, err := strconv.ParseFloat(strings.TrimSpace(v), 64)
		if err != nil {
			return fmt.Errorf("invalid %sLLM_MAX_BUDGET_USD: %w", EnvPrefix, err)
		}
		cfg.LLMMaxBudgetUSD = f
	}
	if v, ok := lookup(EnvPrefix + "LLM_TOOLS"); ok {
		cfg.LLMTools = strings.TrimSpace(v)
	}
	if err := envInt(lookup, "LLM_MAX_TURNS", &cfg.LLMMaxTurns); err != nil {
		return err
	}
	return envDuration(lookup, "LLM_TIMEOUT", &cfg.LLMTimeout)
}

func applyAgentEnv(cfg *Config, lookup func(string) (string, bool)) error {
	for name, dst := range map[string]*string{
		"AGENT_IMAGE":             &cfg.AgentImage,
		"AGENT_ACTOR":             &cfg.AgentActor,
		"AGENT_SERVICE_ACCOUNT":   &cfg.AgentServiceAccount,
		"AGENT_API_URL":           &cfg.AgentAPIURL,
		"AGENT_TOKEN_SECRET":      &cfg.AgentTokenSecret,
		"AGENT_CPU_REQUEST":       &cfg.AgentCPURequest,
		"AGENT_MEMORY_REQUEST":    &cfg.AgentMemoryRequest,
		"AGENT_CPU_LIMIT":         &cfg.AgentCPULimit,
		"AGENT_MEMORY_LIMIT":      &cfg.AgentMemoryLimit,
		"AGENT_PERSONA_URL":       &cfg.AgentPersonaURL,
		"AGENT_KUBE_VAULT_PATH":   &cfg.AgentKubeVaultPath,
		"AGENT_KUBE_NAMESPACE":    &cfg.AgentKubeNamespace,
		"AGENT_KUBE_SERVER":       &cfg.AgentKubeServer,
		"CCPROXY_IMAGE":           &cfg.CCProxyImage,
		"CCPROXY_URL":             &cfg.CCProxyURL,
		"CCPROXY_ROLE":            &cfg.CCProxyRole,
		"CCPROXY_OIDC_ROLE":       &cfg.CCProxyOIDCRole,
		"CCPROXY_VAULT_ADDR":      &cfg.CCProxyVaultAddr,
		"CCPROXY_VAULT_K8S_MOUNT": &cfg.CCProxyVaultK8sMount,
		"CCPROXY_VAULT_K8S_ROLE":  &cfg.CCProxyVaultK8sRole,
	} {
		if v, ok := lookup(EnvPrefix + name); ok && strings.TrimSpace(v) != "" {
			*dst = strings.TrimSpace(v)
		}
	}
	if v, ok := lookup(EnvPrefix + "AGENT_CONTEXT"); ok && strings.TrimSpace(v) != "" {
		cfg.AgentContext = v
	}
	if v, ok := lookup(EnvPrefix + "AGENT_KUBE_CLUSTER_WIDE"); ok && strings.TrimSpace(v) != "" {
		b, err := strconv.ParseBool(strings.TrimSpace(v))
		if err != nil {
			return fmt.Errorf("invalid %sAGENT_KUBE_CLUSTER_WIDE (agent_kube_cluster_wide): %w", EnvPrefix, err)
		}
		cfg.AgentKubeClusterWide = b
	}
	if err := envInt(lookup, "AGENT_MAX_CONCURRENT", &cfg.AgentMaxConcurrent); err != nil {
		return err
	}
	for name, dst := range map[string]*time.Duration{
		"AGENT_INTERVAL":         &cfg.AgentInterval,
		"AGENT_TIMEOUT":          &cfg.AgentTimeout,
		"AGENT_MAX_INCIDENT_AGE": &cfg.AgentMaxIncidentAge,
	} {
		if err := envDuration(lookup, name, dst); err != nil {
			return err
		}
	}
	return nil
}

// applyGroupEnv reads AUTOSRE_GROUP_RULES as a JSON object, since rules nest.
func applyGroupEnv(cfg *Config, lookup func(string) (string, bool)) error {
	if v, ok := lookup(EnvPrefix + "GROUP_ENABLED"); ok && strings.TrimSpace(v) != "" {
		b, err := strconv.ParseBool(strings.TrimSpace(v))
		if err != nil {
			return fmt.Errorf("invalid %sGROUP_ENABLED: %w", EnvPrefix, err)
		}
		cfg.GroupEnabled = b
	}
	if v, ok := lookup(EnvPrefix + "GROUP_IGNORE_LABELS"); ok && v != "" {
		cfg.GroupIgnoreLabels = splitList(v)
	}
	if v, ok := lookup(EnvPrefix + "GROUP_RULES"); ok && strings.TrimSpace(v) != "" {
		var rules map[string]incident.GroupRule
		dec := json.NewDecoder(strings.NewReader(v))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&rules); err != nil {
			return fmt.Errorf("invalid %sGROUP_RULES: want a JSON object of alertname to rule: %w", EnvPrefix, err)
		}
		if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
			return fmt.Errorf("invalid %sGROUP_RULES: want a single JSON object, found trailing data", EnvPrefix)
		}
		cfg.GroupRules = rules
	}
	if err := envInt(lookup, "GROUP_MAX_SIZE", &cfg.GroupMaxSize); err != nil {
		return err
	}
	for name, dst := range map[string]*time.Duration{
		"GROUP_JOIN_WINDOW": &cfg.GroupJoinWindow,
		"GROUP_SETTLE":      &cfg.GroupSettle,
	} {
		if err := envDuration(lookup, name, dst); err != nil {
			return err
		}
	}
	return nil
}

func applyIssueEnv(cfg *Config, lookup func(string) (string, bool)) error {
	for name, dst := range map[string]*string{
		"GITHUB_APP_ID":           &cfg.GitHubAppID,
		"GITHUB_PRIVATE_KEY_FILE": &cfg.GitHubPrivateKeyFile,
		"GITHUB_API_URL":          &cfg.GitHubAPIURL,
		"ISSUE_LABEL":             &cfg.IssueLabel,
	} {
		if v, ok := lookup(EnvPrefix + name); ok && v != "" {
			*dst = strings.TrimSpace(v)
		}
	}
	if v, ok := lookup(EnvPrefix + "GITHUB_PRIVATE_KEY"); ok {
		cfg.GitHubPrivateKey = strings.TrimSpace(v)
	}
	if v, ok := lookup(EnvPrefix + "GITHUB_INSTALLATION_ID"); ok && v != "" {
		n, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64)
		if err != nil {
			return fmt.Errorf("invalid %sGITHUB_INSTALLATION_ID: %w", EnvPrefix, err)
		}
		cfg.GitHubInstallationID = n
	}
	if v, ok := lookup(EnvPrefix + "ISSUE_MAX_ATTEMPTS"); ok && v != "" {
		n, err := strconv.Atoi(strings.TrimSpace(v))
		if err != nil {
			return fmt.Errorf("invalid %sISSUE_MAX_ATTEMPTS: %w", EnvPrefix, err)
		}
		cfg.IssueMaxAttempts = n
	}
	for name, dst := range map[string]*map[string][]string{"ISSUE_ALLOWED_REPOS": &cfg.IssueAllowedRepos, "ISSUE_PRIVATE_REPOS": &cfg.IssuePrivateRepos} {
		if v, ok := lookup(EnvPrefix + name); ok && v != "" {
			m, err := targetMap(v)
			if err != nil {
				return fmt.Errorf("invalid %s%s: %w", EnvPrefix, name, err)
			}
			*dst = m
		}
	}
	if v, ok := lookup(EnvPrefix + "ISSUE_API_LABELS"); ok && v != "" {
		cfg.IssueAPILabels = splitList(v)
	}
	if v, ok := lookup(EnvPrefix + "API_TOKEN"); ok {
		cfg.APIToken = strings.TrimSpace(v)
	}
	return applyActorEnv(cfg, lookup)
}

// applyActorEnv reads AUTOSRE_API_ACTORS as name:class[:approver],... and then each actor's token.
func applyActorEnv(cfg *Config, lookup func(string) (string, bool)) error {
	if v, ok := lookup(EnvPrefix + "API_ACTORS"); ok && v != "" {
		cfg.APIActors = nil
		for _, s := range splitList(v) {
			parts := strings.Split(s, ":")
			if len(parts) < 2 || len(parts) > 3 || (len(parts) == 3 && parts[2] != "approver") {
				return fmt.Errorf("invalid %sAPI_ACTORS entry %q: want name:class or name:human:approver", EnvPrefix, s)
			}
			cfg.APIActors = append(cfg.APIActors, APIActor{Name: parts[0], Class: parts[1], Approver: len(parts) == 3})
		}
	}
	cfg.APIActorTokens = nil
	for _, a := range cfg.APIActors {
		if v, ok := lookup(APITokenEnv(a.Name)); ok {
			if cfg.APIActorTokens == nil {
				cfg.APIActorTokens = map[string]string{}
			}
			cfg.APIActorTokens[a.Name] = strings.TrimSpace(v)
		}
	}
	return nil
}

func splitList(v string) []string {
	var out []string
	for _, s := range strings.Split(v, ",") {
		if s = strings.TrimSpace(s); s != "" {
			out = append(out, s)
		}
	}
	return out
}

// targetMap reads a comma-separated env list of provider:path, where a bare owner/repo means github.
func targetMap(v string) (map[string][]string, error) {
	m := map[string][]string{}
	for _, s := range splitList(v) {
		t, err := provider.ParseTarget(s)
		if err != nil {
			return nil, err
		}
		m[t.Provider] = append(m[t.Provider], t.Path)
	}
	return m, nil
}

func targets(m map[string][]string) ([]provider.Target, error) {
	var out []provider.Target
	for _, name := range slices.Sorted(maps.Keys(m)) {
		for _, path := range m[name] {
			t, err := provider.NewTarget(name, path)
			if err != nil {
				return nil, fmt.Errorf("%s:%s: %w", name, path, err)
			}
			out = append(out, t)
		}
	}
	return out, nil
}

// AllowedTargets is the issue allowlist as provider-qualified targets.
func (c Config) AllowedTargets() []provider.Target {
	t, _ := targets(c.IssueAllowedRepos)
	return t
}

// PrivateTargets are the targets that take evidence and skip the public scrub.
func (c Config) PrivateTargets() []provider.Target {
	t, _ := targets(c.IssuePrivateRepos)
	return t
}

func envInt(lookup func(string) (string, bool), name string, dst *int) error {
	v, ok := lookup(EnvPrefix + name)
	if !ok || v == "" {
		return nil
	}
	n, err := strconv.Atoi(strings.TrimSpace(v))
	if err != nil {
		return fmt.Errorf("invalid %s%s: %w", EnvPrefix, name, err)
	}
	*dst = n
	return nil
}

func envDuration(lookup func(string) (string, bool), name string, dst *time.Duration) error {
	v, ok := lookup(EnvPrefix + name)
	if !ok || v == "" {
		return nil
	}
	d, err := time.ParseDuration(v)
	if err != nil {
		return fmt.Errorf("invalid %s%s: %w", EnvPrefix, name, err)
	}
	*dst = d
	return nil
}

// Validate reports the first invalid field.
func (c Config) Validate() error {
	if c.ListenAddr == "" {
		return errors.New("listen_addr must not be empty")
	}
	if _, err := c.SlogLevel(); err != nil {
		return err
	}
	switch c.LogFormat {
	case "json", "text":
	default:
		return fmt.Errorf("log_format must be json or text, got %q", c.LogFormat)
	}
	if c.ShutdownDelay != 0 && c.ShutdownDelay < minDuration {
		return fmt.Errorf("shutdown_delay must be 0 or at least %s, got %s", minDuration, c.ShutdownDelay)
	}
	if c.ShutdownTimeout < minDuration {
		return fmt.Errorf("shutdown_timeout must be at least %s, got %s", minDuration, c.ShutdownTimeout)
	}
	if err := c.validateInbox(); err != nil {
		return err
	}
	if err := c.validateIncidents(); err != nil {
		return err
	}
	if err := c.validateGroups(); err != nil {
		return err
	}
	if err := c.validateLeader(); err != nil {
		return err
	}
	if err := c.validateIssues(); err != nil {
		return err
	}
	if err := c.validateWikiShape(); err != nil {
		return err
	}
	if err := c.validateLLM(); err != nil {
		return err
	}
	if err := c.validateAgent(); err != nil {
		return err
	}
	return c.validateOIDC()
}

const (
	minLLMTimeout      = 10 * time.Second
	maxLLMTimeout      = time.Hour
	maxLLMTurns        = 100
	maxLLMBudgetUSD    = 100
	maxLLMCommandArgs  = 32
	maxLLMCommandArgSz = 4096
)

func (c Config) validateLLM() error {
	if len(c.LLMCommand) == 0 || len(c.LLMCommand) > maxLLMCommandArgs {
		return fmt.Errorf("llm_command must hold 1 to %d arguments", maxLLMCommandArgs)
	}
	for i, a := range c.LLMCommand {
		if len(a) > maxLLMCommandArgSz {
			return fmt.Errorf("llm_command[%d] must be at most %d bytes", i, maxLLMCommandArgSz)
		}
	}
	if err := llm.ValidateCommand(c.LLMCommand); err != nil {
		return fmt.Errorf("llm_command: %w", err)
	}
	if err := llm.ValidateModel(c.LLMModel); err != nil {
		return fmt.Errorf("llm_model: %w", err)
	}
	if err := llm.ValidateTools(c.LLMTools); err != nil {
		return fmt.Errorf("llm_tools: %w", err)
	}
	if c.LLMTimeout < minLLMTimeout || c.LLMTimeout > maxLLMTimeout {
		return fmt.Errorf("llm_timeout must be between %s and %s, got %s", minLLMTimeout, maxLLMTimeout, c.LLMTimeout)
	}
	if c.LLMMaxTurns < 0 || c.LLMMaxTurns > maxLLMTurns {
		return fmt.Errorf("llm_max_turns must be 0 (no cap) to %d, got %d", maxLLMTurns, c.LLMMaxTurns)
	}
	if !(c.LLMMaxBudgetUSD >= 0 && c.LLMMaxBudgetUSD <= maxLLMBudgetUSD) {
		return fmt.Errorf("llm_max_budget_usd must be 0 (no cap) to %d, got %v", maxLLMBudgetUSD, c.LLMMaxBudgetUSD)
	}
	return nil
}

const (
	maxAgentConcurrent = 50
	minAgentTimeout    = time.Minute
	maxAgentTimeout    = 6 * time.Hour
	minAgentAge        = time.Minute
)

var (
	imageRE     = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._/:@-]{0,511}$`)
	vaultPathRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._/-]{0,127}$`)
)

// AgentEnabled reports whether the leader runs investigation Jobs.
func (c Config) AgentEnabled() bool { return c.AgentImage != "" }

// agentActorIsLLM reports whether agent_actor is an llm API actor, so the controller can queue runs it may move.
func (c Config) agentActorIsLLM() bool {
	if c.AgentActor == LegacyAPIActor {
		return true
	}
	for _, a := range c.APIActors {
		if a.Name == c.AgentActor {
			return a.Class == string(auth.ClassLLM)
		}
	}
	return false
}

func httpBase(raw string, httpsOnly bool) bool {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.RawQuery != "" || u.Fragment != "" || u.User != nil {
		return false
	}
	return u.Scheme == "https" || (u.Scheme == "http" && !httpsOnly)
}

// maxPersonaURL bounds agent_persona_url, which is passed to every Job as env.
const maxPersonaURL = 2048

func validPersonaURL(raw string) bool {
	if len(raw) > maxPersonaURL {
		return false
	}
	u, err := url.Parse(raw)
	return err == nil && (u.Scheme == "https" || u.Scheme == "http") && u.Host != "" && u.Fragment == "" && u.User == nil
}

func (c Config) validateAgent() error {
	if c.AgentInterval < minDuration {
		return fmt.Errorf("agent_interval must be at least %s, got %s", minDuration, c.AgentInterval)
	}
	if c.AgentMaxConcurrent < 1 || c.AgentMaxConcurrent > maxAgentConcurrent {
		return fmt.Errorf("agent_max_concurrent must be 1 to %d, got %d", maxAgentConcurrent, c.AgentMaxConcurrent)
	}
	if c.AgentTimeout < minAgentTimeout || c.AgentTimeout > maxAgentTimeout {
		return fmt.Errorf("agent_timeout must be between %s and %s, got %s", minAgentTimeout, maxAgentTimeout, c.AgentTimeout)
	}
	if c.AgentMaxIncidentAge < minAgentAge {
		return fmt.Errorf("agent_max_incident_age must be at least %s, got %s", minAgentAge, c.AgentMaxIncidentAge)
	}
	if !auth.NameRE.MatchString(c.AgentActor) || c.AgentActor == auth.System.Name {
		return fmt.Errorf("agent_actor must be an api actor name, got %q", c.AgentActor)
	}
	for key, v := range map[string]string{"ccproxy_oidc_role": c.CCProxyOIDCRole, "ccproxy_vault_k8s_mount": c.CCProxyVaultK8sMount, "ccproxy_vault_k8s_role": c.CCProxyVaultK8sRole} {
		if !vaultPathRE.MatchString(v) {
			return fmt.Errorf("%s must be a Vault name, got %q", key, v)
		}
	}
	if _, err := agentjob.Resources(c.AgentCPURequest, c.AgentMemoryRequest, c.AgentCPULimit, c.AgentMemoryLimit); err != nil {
		return err
	}
	if c.AgentPersonaURL != "" && !validPersonaURL(c.AgentPersonaURL) {
		return fmt.Errorf("agent_persona_url must be an http(s) URL of at most %d characters without fragment or credentials", maxPersonaURL)
	}
	if err := c.validateAgentKube(); err != nil {
		return err
	}
	if !c.AgentEnabled() {
		return nil
	}
	if !imageRE.MatchString(c.AgentImage) {
		return fmt.Errorf("agent_image must be an image reference, got %q", c.AgentImage)
	}
	if !imageRE.MatchString(c.CCProxyImage) {
		return fmt.Errorf("ccproxy_image must be an image reference when agent_image is set, got %q", c.CCProxyImage)
	}
	if !c.agentActorIsLLM() {
		return fmt.Errorf("agent_actor %s must be an llm api actor when agent_image is set", c.AgentActor)
	}
	if c.AgentActor == LegacyAPIActor && c.APIToken == "" {
		return fmt.Errorf("agent_actor %s needs %sAPI_TOKEN when agent_image is set", LegacyAPIActor, EnvPrefix)
	}
	if !dnsSubdomainRE.MatchString(c.AgentServiceAccount) {
		return fmt.Errorf("agent_service_account must be a DNS subdomain name, got %q", c.AgentServiceAccount)
	}
	if !dnsSubdomainRE.MatchString(c.AgentTokenSecret) {
		return fmt.Errorf("agent_token_secret must name a Secret when agent_image is set, got %q", c.AgentTokenSecret)
	}
	if !httpBase(c.AgentAPIURL, false) {
		return errors.New("agent_api_url must be an http(s) base URL without query, fragment or credentials when agent_image is set")
	}
	if !httpBase(c.CCProxyURL, false) {
		return errors.New("ccproxy_url must be an http(s) base URL without query, fragment or credentials when agent_image is set")
	}
	if !httpBase(c.CCProxyVaultAddr, true) {
		return errors.New("ccproxy_vault_addr must be an https URL without query, fragment or credentials when agent_image is set")
	}
	if strings.TrimSpace(c.CCProxyRole) == "" || strings.ContainsAny(c.CCProxyRole, " \t\r\n") {
		return errors.New("ccproxy_role must be set when agent_image is set")
	}
	if c.LLMTimeout >= c.AgentTimeout {
		return fmt.Errorf("llm_timeout %s must be shorter than agent_timeout %s", c.LLMTimeout, c.AgentTimeout)
	}
	return nil
}

// maxAgentContext bounds agent_context, which is passed to every Job as env and added to every prompt.
const maxAgentContext = 8 << 10

func (c Config) validateAgentKube() error {
	if len(c.AgentContext) > maxAgentContext || !utf8.ValidString(c.AgentContext) || strings.ContainsRune(c.AgentContext, 0) {
		return fmt.Errorf("agent_context must be UTF-8 text without NUL bytes of at most %d bytes", maxAgentContext)
	}
	if c.AgentKubeVaultPath == "" {
		return nil
	}
	if !vaultPathRE.MatchString(c.AgentKubeVaultPath) || strings.Contains(c.AgentKubeVaultPath, "..") {
		return fmt.Errorf("agent_kube_vault_path must be a Vault path, got %q", c.AgentKubeVaultPath)
	}
	if c.AgentKubeNamespace != "" && !dnsLabelRE.MatchString(c.AgentKubeNamespace) {
		return fmt.Errorf("agent_kube_namespace must be a namespace name, got %q", c.AgentKubeNamespace)
	}
	if !httpBase(c.AgentKubeServer, true) {
		return errors.New("agent_kube_server must be an https URL without query, fragment or credentials when agent_kube_vault_path is set")
	}
	return nil
}

// AgentSpec is the investigation Job template for namespace.
func (c Config) AgentSpec(namespace string) (agentjob.Spec, error) {
	res, err := agentjob.Resources(c.AgentCPURequest, c.AgentMemoryRequest, c.AgentCPULimit, c.AgentMemoryLimit)
	if err != nil {
		return agentjob.Spec{}, err
	}
	kubeNS := c.AgentKubeNamespace
	if kubeNS == "" {
		kubeNS = namespace
	}
	return agentjob.Spec{
		Namespace:       namespace,
		Image:           c.AgentImage,
		ServiceAccount:  c.AgentServiceAccount,
		Timeout:         c.AgentTimeout,
		APIURL:          c.AgentAPIURL,
		TokenSecret:     c.AgentTokenSecret,
		Resources:       res,
		CCProxyImage:    c.CCProxyImage,
		CCProxyURL:      c.CCProxyURL,
		CCProxyRole:     c.CCProxyRole,
		VaultAddr:       c.CCProxyVaultAddr,
		VaultK8sMount:   c.CCProxyVaultK8sMount,
		VaultK8sRole:    c.CCProxyVaultK8sRole,
		CCProxyOIDCRole: c.CCProxyOIDCRole,
		LLMModel:        c.LLMModel,
		LLMTimeout:      c.LLMTimeout,
		LLMMaxTurns:     c.LLMMaxTurns,
		LLMMaxBudgetUSD: c.LLMMaxBudgetUSD,
		LLMTools:        c.LLMTools,
		PersonaURL:      c.AgentPersonaURL,
		KubeVaultPath:   c.AgentKubeVaultPath,
		KubeNamespace:   kubeNS,
		KubeServer:      c.AgentKubeServer,
		KubeClusterWide: c.AgentKubeClusterWide,
		Context:         c.AgentContext,
	}, nil
}

// maxWikiAPITimeout keeps a wiki page from hanging on autosre well past the API's own 5s read deadline.
const maxWikiAPITimeout = time.Minute

func (c Config) validateWikiShape() error {
	if c.WikiAPIURL != "" {
		u, err := url.Parse(c.WikiAPIURL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.RawQuery != "" || u.Fragment != "" || u.User != nil {
			return errors.New("wiki_api_url must be an http(s) base URL without query, fragment or credentials")
		}
	}
	if c.WikiAPITimeout < minDuration || c.WikiAPITimeout > maxWikiAPITimeout {
		return fmt.Errorf("wiki_api_timeout must be between %s and %s, got %s", minDuration, maxWikiAPITimeout, c.WikiAPITimeout)
	}
	return nil
}

// ValidateWiki checks what `autosre wiki` needs beyond Validate.
func (c Config) ValidateWiki() error {
	if c.WikiAPIURL == "" {
		return errors.New("wiki_api_url must be set for the wiki")
	}
	if c.WikiAPITokenFile == "" {
		return errors.New("wiki_api_token_file must be set for the wiki")
	}
	if c.WikiCSRFKeyFile == "" {
		return errors.New("wiki_csrf_key_file must be set for the wiki")
	}
	return nil
}

// MinCSRFKeyLen is the shortest form-signing key the wiki accepts.
const MinCSRFKeyLen = 32

// WikiCSRFKey reads the form-signing key from wiki_csrf_key_file; errors never quote the file's contents.
func (c Config) WikiCSRFKey() ([]byte, error) {
	b, err := os.ReadFile(c.WikiCSRFKeyFile)
	if err != nil {
		return nil, errors.New("read wiki_csrf_key_file failed")
	}
	key := strings.TrimSpace(string(b))
	if len(key) < MinCSRFKeyLen || strings.ContainsAny(key, " \t\r\n") {
		return nil, fmt.Errorf("wiki_csrf_key_file must hold one key of at least %d characters", MinCSRFKeyLen)
	}
	return []byte(key), nil
}

// WikiAPIToken reads the delegate token from wiki_api_token_file; errors never quote the file's contents.
func (c Config) WikiAPIToken() (string, error) {
	b, err := os.ReadFile(c.WikiAPITokenFile)
	if err != nil {
		return "", errors.New("read wiki_api_token_file failed")
	}
	tok := strings.TrimSpace(string(b))
	if len(tok) < auth.MinTokenLen || strings.ContainsAny(tok, " \t\r\n") {
		return "", fmt.Errorf("wiki_api_token_file must hold one token of at least %d characters", auth.MinTokenLen)
	}
	return tok, nil
}

func (c Config) validateOIDC() error {
	if !c.OIDCEnabled() {
		if c.OIDCAudience != "" || c.OIDCUserGroup != "" || c.OIDCApproverGroup != "" || c.OIDCCAFile != "" {
			return errors.New("oidc_issuer_url must be set when any other oidc setting is")
		}
		for _, a := range c.APIActors {
			if a.Class == string(auth.ClassDelegate) {
				return fmt.Errorf("api actor %s is a delegate, which needs oidc_issuer_url", a.Name)
			}
		}
		return nil
	}
	u, err := url.Parse(c.OIDCIssuerURL)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.RawQuery != "" || u.Fragment != "" || u.User != nil {
		return errors.New("oidc_issuer_url must be an https URL without query, fragment or credentials")
	}
	for key, v := range map[string]string{"oidc_audience": c.OIDCAudience, "oidc_groups_claim": c.OIDCGroupsClaim, "oidc_user_group": c.OIDCUserGroup} {
		if strings.TrimSpace(v) == "" {
			return fmt.Errorf("%s must be set when oidc_issuer_url is", key)
		}
	}
	if c.OIDCCAFile != "" {
		if _, err := os.Stat(c.OIDCCAFile); err != nil {
			return fmt.Errorf("oidc_ca_file: %w", err)
		}
	}
	return nil
}

var (
	dnsSubdomainRE = regexp.MustCompile(`^[a-z0-9]([-a-z0-9.]{0,251}[a-z0-9])?$`)
	dnsLabelRE     = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$`)
)

func (c Config) validateLeader() error {
	if !slices.Contains(leader.Modes, c.LeaderElection) {
		return fmt.Errorf("leader_election must be one of %s, got %q", strings.Join(leader.Modes, ", "), c.LeaderElection)
	}
	if !dnsSubdomainRE.MatchString(c.LeaderElectionLease) {
		return fmt.Errorf("leader_election_lease must be a DNS subdomain name, got %q", c.LeaderElectionLease)
	}
	if c.LeaderElectionNamespace != "" && !dnsLabelRE.MatchString(c.LeaderElectionNamespace) {
		return fmt.Errorf("leader_election_namespace must be a DNS label, got %q", c.LeaderElectionNamespace)
	}
	if c.PodName != "" && !dnsSubdomainRE.MatchString(c.PodName) {
		return fmt.Errorf("%sPOD_NAME must be a DNS subdomain name", EnvPrefix)
	}
	return nil
}

var appIDRE = regexp.MustCompile(`^[A-Za-z0-9.]{1,64}$`)

// validLabel follows GitHub's 50 character cap on label names.
func validLabel(l string) bool {
	return l != "" && len(l) <= 50 && strings.TrimSpace(l) == l && !strings.ContainsAny(l, "\r\n")
}

// maxGitHubTimeout keeps one slow request well inside the writer's per-incident work budget.
const maxGitHubTimeout = time.Minute

func (c Config) validateIssues() error {
	if c.IssuesEnabled() {
		if !appIDRE.MatchString(c.GitHubAppID) {
			return errors.New("github_app_id must be the App's numeric ID or client ID")
		}
		if c.GitHubInstallationID <= 0 {
			return errors.New("github_installation_id must be set when github_app_id is")
		}
		if (c.GitHubPrivateKeyFile == "") == (c.GitHubPrivateKey == "") {
			return fmt.Errorf("set exactly one of github_private_key_file and %sGITHUB_PRIVATE_KEY", EnvPrefix)
		}
	} else if c.GitHubInstallationID != 0 || c.GitHubPrivateKeyFile != "" || c.GitHubPrivateKey != "" {
		return errors.New("github_app_id must be set when any other GitHub App setting is")
	}
	u, err := url.Parse(c.GitHubAPIURL)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || u.RawQuery != "" || u.User != nil {
		return errors.New("github_api_url must be an http(s) base URL without query or credentials")
	}
	if c.GitHubTimeout < minDuration || c.GitHubTimeout > maxGitHubTimeout {
		return fmt.Errorf("github_timeout must be between %s and %s, got %s", minDuration, maxGitHubTimeout, c.GitHubTimeout)
	}
	for key, m := range map[string]map[string][]string{"issue_allowed_repos": c.IssueAllowedRepos, "issue_private_repos": c.IssuePrivateRepos} {
		if _, err := targets(m); err != nil {
			return fmt.Errorf("%s: %w", key, err)
		}
		for _, p := range m["github"] {
			if !github.ValidRepo(p) {
				return fmt.Errorf("%s.github must hold owner/name, got %q", key, p)
			}
		}
	}
	if len(c.IssueAPILabels) > 100 {
		return errors.New("issue_api_labels may hold at most 100 labels")
	}
	for i, l := range c.IssueAPILabels {
		if !validLabel(l) || strings.Contains(l, ",") {
			return fmt.Errorf("issue_api_labels[%d] must be 1 to 50 characters with no comma, newline or surrounding space, got %q", i, l)
		}
	}
	if c.APIToken != "" && len(c.APIToken) < minWebhookTokenLen {
		return fmt.Errorf("%sAPI_TOKEN must be at least %d characters", EnvPrefix, minWebhookTokenLen)
	}
	if err := c.validateActors(); err != nil {
		return err
	}
	if !validLabel(c.IssueLabel) {
		return fmt.Errorf("issue_label must be 1 to 50 characters with no newline or surrounding space, got %q", c.IssueLabel)
	}
	if c.IssueInterval < minDuration {
		return fmt.Errorf("issue_interval must be at least %s, got %s", minDuration, c.IssueInterval)
	}
	if c.IssuePollInterval < minIssuePollInterval {
		return fmt.Errorf("issue_poll_interval must be at least %s, got %s", minIssuePollInterval, c.IssuePollInterval)
	}
	if c.IssueMaxAttempts < 1 || c.IssueMaxAttempts > maxIssueAttempts {
		return fmt.Errorf("issue_max_attempts must be 1 to %d, got %d", maxIssueAttempts, c.IssueMaxAttempts)
	}
	if c.IssueBreakerFailures < 1 || c.IssueBreakerFailures > maxBreakerFailures {
		return fmt.Errorf("issue_breaker_failures must be 1 to %d, got %d", maxBreakerFailures, c.IssueBreakerFailures)
	}
	if c.IssueBreakerCooldown < minDuration || c.IssueBreakerCooldown > maxBreakerCooldown {
		return fmt.Errorf("issue_breaker_cooldown must be between %s and %s, got %s", minDuration, maxBreakerCooldown, c.IssueBreakerCooldown)
	}
	return nil
}

const (
	maxBreakerFailures = 100
	maxBreakerCooldown = time.Hour
	// minStormWindow keeps a window longer than a processing pass; maxStormWindow bounds how long a storm holds alerts back.
	minStormWindow = time.Minute
	maxStormWindow = 24 * time.Hour
	maxStormLimit  = 10000
)

const maxIssueAttempts = 1000

func (c Config) validateActors() error {
	names := map[string]bool{}
	tokens := map[string]bool{c.APIToken: c.APIToken != ""}
	for i, a := range c.APIActors {
		class, err := auth.ParseClass(a.Class)
		if err != nil {
			return fmt.Errorf("api_actors[%d]: %w", i, err)
		}
		if err := (auth.Actor{Name: a.Name, Class: class, Approver: a.Approver}).Validate(); err != nil {
			return fmt.Errorf("api_actors[%d]: %w", i, err)
		}
		if a.Name == LegacyAPIActor || names[a.Name] {
			return fmt.Errorf("api_actors[%d]: name %q is reserved or repeated", i, a.Name)
		}
		names[a.Name] = true
		tok := c.APIActorTokens[a.Name]
		if len(tok) < auth.MinTokenLen {
			return fmt.Errorf("%s must be set to at least %d characters for api actor %s", APITokenEnv(a.Name), auth.MinTokenLen, a.Name)
		}
		if tokens[tok] {
			return fmt.Errorf("%s must differ from every other api token", APITokenEnv(a.Name))
		}
		tokens[tok] = true
	}
	return nil
}

// maxIncidentCooldown catches unit slips such as 30h meant as 30m, which would hold fixed incidents open for days.
const maxIncidentCooldown = 7 * 24 * time.Hour

func (c Config) validateIncidents() error {
	if c.IncidentInterval < minDuration {
		return fmt.Errorf("incident_interval must be at least %s, got %s", minDuration, c.IncidentInterval)
	}
	if c.IncidentCooldown != 0 && (c.IncidentCooldown < minDuration || c.IncidentCooldown > maxIncidentCooldown) {
		return fmt.Errorf("incident_cooldown must be 0 or between %s and %s, got %s", minDuration, maxIncidentCooldown, c.IncidentCooldown)
	}
	if c.StormWindow < minStormWindow || c.StormWindow > maxStormWindow {
		return fmt.Errorf("storm_window must be between %s and %s, got %s", minStormWindow, maxStormWindow, c.StormWindow)
	}
	if c.StormGlobalLimit < 1 || c.StormGlobalLimit > maxStormLimit {
		return fmt.Errorf("storm_global_limit must be 1 to %d, got %d", maxStormLimit, c.StormGlobalLimit)
	}
	if c.StormRuleLimit < 1 || c.StormRuleLimit > c.StormGlobalLimit {
		return fmt.Errorf("storm_rule_limit must be 1 to storm_global_limit (%d), got %d", c.StormGlobalLimit, c.StormRuleLimit)
	}
	return nil
}

const (
	minGroupJoinWindow = time.Minute
	maxGroupJoinWindow = 7 * 24 * time.Hour
	maxGroupSize       = 10000
	maxGroupSettle     = time.Hour
	maxGroupRules      = 1000
)

// GroupConfig is what incident group key derivation needs.
func (c Config) GroupConfig() incident.GroupConfig {
	return incident.GroupConfig{IgnoreLabels: c.GroupIgnoreLabels, Rules: c.GroupRules}
}

func (c Config) validateGroups() error {
	for i, l := range c.GroupIgnoreLabels {
		if !incident.ValidLabelName(l) || l == "alertname" {
			return fmt.Errorf("group_ignore_labels[%d] must be a label name other than alertname, got %q", i, l)
		}
	}
	if len(c.GroupRules) > maxGroupRules {
		return fmt.Errorf("group_rules may hold at most %d rules", maxGroupRules)
	}
	for _, name := range slices.Sorted(maps.Keys(c.GroupRules)) {
		if name == "" || strings.TrimSpace(name) != name {
			return fmt.Errorf("group_rules keys must be alertnames without surrounding whitespace, got %q", name)
		}
		if err := c.GroupRules[name].Validate(); err != nil {
			return fmt.Errorf("group_rules[%s]: %w", name, err)
		}
	}
	if c.GroupJoinWindow < minGroupJoinWindow || c.GroupJoinWindow > maxGroupJoinWindow {
		return fmt.Errorf("group_join_window must be between %s and %s, got %s", minGroupJoinWindow, maxGroupJoinWindow, c.GroupJoinWindow)
	}
	if c.GroupMaxSize < 2 || c.GroupMaxSize > maxGroupSize {
		return fmt.Errorf("group_max_size must be 2 to %d, got %d", maxGroupSize, c.GroupMaxSize)
	}
	if c.GroupSettle < minDuration || c.GroupSettle > maxGroupSettle {
		return fmt.Errorf("group_settle must be between %s and %s, got %s", minDuration, maxGroupSettle, c.GroupSettle)
	}
	if c.GroupSettle >= c.GroupJoinWindow {
		return fmt.Errorf("group_settle must be less than group_join_window (%s), got %s", c.GroupJoinWindow, c.GroupSettle)
	}
	return nil
}

func (c Config) validateInbox() error {
	if c.WebhookToken != "" && len(c.WebhookToken) < minWebhookTokenLen {
		return fmt.Errorf("%sWEBHOOK_TOKEN must be at least %d characters", EnvPrefix, minWebhookTokenLen)
	}
	if c.WebhookMaxBodyBytes < 1024 {
		return fmt.Errorf("webhook_max_body_bytes must be at least 1024, got %d", c.WebhookMaxBodyBytes)
	}
	for i, raw := range c.AlertmanagerURLs {
		u, err := url.Parse(raw)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.RawQuery != "" || u.User != nil {
			return fmt.Errorf("alertmanager_urls[%d] must be an http(s) base URL without query or credentials", i)
		}
	}
	if c.PollInterval < minDuration {
		return fmt.Errorf("poll_interval must be at least %s, got %s", minDuration, c.PollInterval)
	}
	if c.PollTimeout < minDuration || c.PollTimeout > c.PollInterval {
		return fmt.Errorf("poll_timeout must be between %s and poll_interval, got %s", minDuration, c.PollTimeout)
	}
	if _, err := regexp.Compile(c.PollReceiver); err != nil {
		return fmt.Errorf("poll_receiver is not a valid regexp: %w", err)
	}
	return nil
}

// SlogLevel parses LogLevel.
func (c Config) SlogLevel() (slog.Level, error) {
	var l slog.Level
	if err := l.UnmarshalText([]byte(strings.ToLower(c.LogLevel))); err != nil {
		return 0, fmt.Errorf("log_level must be debug, info, warn or error, got %q", c.LogLevel)
	}
	return l, nil
}

// Logger builds the process logger described by the config.
func (c Config) Logger(w io.Writer) (*slog.Logger, error) {
	level, err := c.SlogLevel()
	if err != nil {
		return nil, err
	}
	opts := &slog.HandlerOptions{Level: level}
	if c.LogFormat == "text" {
		return slog.New(slog.NewTextHandler(w, opts)), nil
	}
	return slog.New(slog.NewJSONHandler(w, opts)), nil
}
