// Command autosre turns alerts into deduplicated, sanitised issues.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/IUCLabs/golib/pg"
	"github.com/prometheus/client_golang/prometheus"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"k8s.io/klog/v2"

	"github.com/IUCLabs/autosre/internal/agent"
	"github.com/IUCLabs/autosre/internal/agentjob"
	"github.com/IUCLabs/autosre/internal/apiclient"
	"github.com/IUCLabs/autosre/internal/auth"
	"github.com/IUCLabs/autosre/internal/config"
	"github.com/IUCLabs/autosre/internal/dbread"
	"github.com/IUCLabs/autosre/internal/inbox"
	"github.com/IUCLabs/autosre/internal/incident"
	incidentapi "github.com/IUCLabs/autosre/internal/incident/api"
	"github.com/IUCLabs/autosre/internal/issue"
	"github.com/IUCLabs/autosre/internal/issue/api"
	issuepoller "github.com/IUCLabs/autosre/internal/issue/poller"
	"github.com/IUCLabs/autosre/internal/issue/provider"
	"github.com/IUCLabs/autosre/internal/issue/provider/github"
	"github.com/IUCLabs/autosre/internal/kubeaccess"
	"github.com/IUCLabs/autosre/internal/leader"
	"github.com/IUCLabs/autosre/internal/llm"
	"github.com/IUCLabs/autosre/internal/oidc"
	"github.com/IUCLabs/autosre/internal/server"
	"github.com/IUCLabs/autosre/internal/wiki"
	"github.com/IUCLabs/autosre/migrations"
)

var version = "dev"

const usage = `usage: autosre <command> [flags]

commands:
  serve     run the HTTP server (probes, metrics, alert intake, incident and issue apis) after migrating the database
  wiki      run the web UI, an autosre API client behind oauth2-proxy
  agent     run one LLM task as a short-lived Job (agent investigate)
  version   print the version
`

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	// A second signal during the drain kills the process.
	context.AfterFunc(ctx, stop)
	code := run(ctx, os.Args[1:], os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		_, _ = fmt.Fprint(stderr, usage)
		return 2
	}
	switch args[0] {
	case "serve":
		if err := serve(ctx, args[1:], stderr); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return 0
			}
			_, _ = fmt.Fprintln(stderr, "autosre:", err)
			return 1
		}
		return 0
	case "wiki":
		if err := wikiCmd(ctx, args[1:], stderr); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return 0
			}
			_, _ = fmt.Fprintln(stderr, "autosre:", err)
			return 1
		}
		return 0
	case "agent":
		if err := agentCmd(ctx, args[1:], stderr); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return 0
			}
			_, _ = fmt.Fprintln(stderr, "autosre:", err)
			return 1
		}
		return 0
	case "version":
		_, _ = fmt.Fprintln(stdout, version)
		return 0
	case "-h", "--help", "help":
		_, _ = fmt.Fprint(stdout, usage)
		return 0
	default:
		_, _ = fmt.Fprintf(stderr, "unknown command %q\n%s", args[0], usage)
		return 2
	}
}

func serve(ctx context.Context, args []string, stderr io.Writer) error {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	fs.SetOutput(stderr)
	configPath := fs.String("config", os.Getenv(config.EnvPrefix+"CONFIG"), "YAML config file (env "+config.EnvPrefix+"CONFIG)")
	if err := fs.Parse(args); err != nil {
		return err
	}

	cfg, err := config.Load(*configPath, os.LookupEnv)
	if err != nil {
		return err
	}
	log, err := cfg.Logger(os.Stdout)
	if err != nil {
		return err
	}
	log.Info("starting autosre", "version", version)

	dsn, err := pg.DSNFromEnv(config.EnvPrefix)
	if err != nil {
		return fmt.Errorf("database config: %w", err)
	}
	pool, err := pg.NewMigrated(ctx, dsn, migrations.FS, pg.MigrateOptions{
		LockName: migrations.LockName,
		Logger:   log,
	})
	if err != nil {
		// pgx errors carry the database host and user, so only debug sees them.
		log.Debug("database startup failed", "err", err)
		return errors.New("database startup failed; set log_level=debug for details")
	}
	defer pool.Close()

	ln, err := net.Listen("tcp", cfg.ListenAddr)
	if err != nil {
		return fmt.Errorf("listen: %w", err)
	}
	srv := server.New(server.Options{
		Log:             log,
		Version:         version,
		DB:              pool,
		ShutdownDelay:   cfg.ShutdownDelay,
		ShutdownTimeout: cfg.ShutdownTimeout,
	})

	store := inbox.NewPGStore(pool)
	metrics := inbox.NewMetrics(srv.Registry())
	if cfg.WebhookToken == "" {
		log.Warn("webhook intake disabled: " + config.EnvPrefix + "WEBHOOK_TOKEN is not set")
	} else {
		wh, err := inbox.NewWebhook(inbox.WebhookOptions{
			Token:        cfg.WebhookToken,
			MaxBodyBytes: cfg.WebhookMaxBodyBytes,
			Store:        store,
			Metrics:      metrics,
			Log:          log,
		})
		if err != nil {
			return err
		}
		srv.Handle("POST "+inbox.WebhookPath, wh)
	}
	poller, err := inbox.NewPoller(inbox.PollerOptions{
		URLs:     cfg.AlertmanagerURLs,
		Interval: cfg.PollInterval,
		Timeout:  cfg.PollTimeout,
		Receiver: cfg.PollReceiver,
		Store:    store,
		Metrics:  metrics,
		Log:      log,
	})
	if err != nil {
		return err
	}
	if len(cfg.AlertmanagerURLs) == 0 {
		log.Warn("alertmanager polling disabled: alertmanager_urls is empty")
	}

	processor, err := incident.NewProcessor(incident.Options{
		DB:       pool,
		Interval: cfg.IncidentInterval,
		Metrics:  incident.NewMetrics(srv.Registry()),
		Log:      log,
		Storm:    &incident.StormLimits{Window: cfg.StormWindow, RuleLimit: cfg.StormRuleLimit, GlobalLimit: cfg.StormGlobalLimit},
	})
	if err != nil {
		return err
	}
	tokens, err := newTokens(cfg)
	if err != nil {
		return err
	}
	reg, targets, err := newTargets(cfg)
	if err != nil {
		return err
	}
	reads := dbread.NewGate(readSlots(pool.Config().MaxConns), dbread.DefaultTimeout)
	writer, err := newIssues(cfg, tokens, pool, reg, targets, reads, srv, log)
	if err != nil {
		return err
	}
	if err := newIncidentAPI(cfg, tokens, pool, targets, reads, srv, log); err != nil {
		return err
	}
	if writer == nil {
		log.Warn("issue writer and api disabled: no issue provider is configured (github_app_id is not set)")
	}
	issuePoller, err := issuepoller.New(issuepoller.Options{
		Store:     issue.NewPGStore(pool),
		Incidents: incident.NewTriageStore(pool),
		Providers: reg,
		Interval:  cfg.IssuePollInterval,
		Cooldown:  cfg.IncidentCooldown,
		Metrics:   issuepoller.NewMetrics(srv.Registry()),
		Log:       log,
	})
	if err != nil {
		return err
	}

	elector, err := newElector(cfg, srv.Registry(), log, rest.InClusterConfig)
	if err != nil {
		return err
	}
	// Only the leader polls and writes; intake, the processor and the APIs run on every replica.
	elector.Add("alertmanager-poller", poller.Run)
	elector.Add("issue-poller", issuePoller.Run)
	if writer != nil {
		elector.Add("issue-writer", writer.Run)
	}
	agents, err := newAgentJobs(cfg, pool, srv.Registry(), log, rest.InClusterConfig, os.ReadFile)
	if err != nil {
		return err
	}
	if agents != nil {
		elector.Add("agent-jobs", agents.Run)
	} else {
		log.Info("agent jobs disabled: agent_image is not set")
	}
	bgCtx, stopBg := context.WithCancel(ctx)
	var wg sync.WaitGroup
	wg.Go(func() { elector.Run(bgCtx) })
	wg.Go(func() { processor.Run(bgCtx) })
	defer wg.Wait()
	defer stopBg()
	return srv.Serve(ctx, ln)
}

// newTokens builds the API actors and, when oidc is configured, the verifier delegates' user tokens go through.
func newTokens(cfg config.Config) (*auth.Tokens, error) {
	tokens, err := auth.NewTokens(cfg.APITokens())
	if err != nil || !cfg.OIDCEnabled() {
		return tokens, err
	}
	v, err := oidc.New(oidc.Config{
		IssuerURL:     cfg.OIDCIssuerURL,
		Audience:      cfg.OIDCAudience,
		GroupsClaim:   cfg.OIDCGroupsClaim,
		UserGroup:     cfg.OIDCUserGroup,
		ApproverGroup: cfg.OIDCApproverGroup,
		CAFile:        cfg.OIDCCAFile,
	})
	if err != nil {
		return nil, err
	}
	reserved := []string{config.LegacyAPIActor}
	for _, a := range cfg.APIActors {
		reserved = append(reserved, a.Name)
	}
	tokens.SetUserVerifier(v, reserved...)
	return tokens, nil
}

// newElector builds the Lease elector, or a pass-through one when election is off or auto mode runs outside a cluster.
func newElector(cfg config.Config, reg prometheus.Registerer, log *slog.Logger, inCluster func() (*rest.Config, error)) (*leader.Elector, error) {
	opts := leader.Options{Metrics: leader.NewMetrics(reg), Log: log}
	client, err := leader.Client(cfg.LeaderElection, inCluster)
	if err != nil {
		return nil, err
	}
	if client == nil {
		log.Info("leader election off; this replica runs the leader-only tasks", "mode", cfg.LeaderElection)
		return leader.New(opts)
	}
	klog.SetSlogLogger(log.With("component", "client-go"))
	if opts.Namespace, err = leader.Namespace(cfg.LeaderElectionNamespace, os.ReadFile); err != nil {
		return nil, err
	}
	if opts.Identity, err = leader.Identity(cfg.PodName, os.Hostname); err != nil {
		return nil, err
	}
	opts.Client = client
	opts.Name = cfg.LeaderElectionLease
	return leader.New(opts)
}

// newAgentJobs builds the investigation Job controller when agent_image is set; it needs in-cluster credentials and namespace.
func newAgentJobs(cfg config.Config, db incident.Beginner, reg prometheus.Registerer, log *slog.Logger,
	inCluster func() (*rest.Config, error), readFile func(string) ([]byte, error)) (*agentjob.Controller, error) {
	if !cfg.AgentEnabled() {
		return nil, nil
	}
	rc, err := inCluster()
	if err != nil {
		return nil, fmt.Errorf("agent jobs need in-cluster kubernetes config: %w", err)
	}
	rc.Timeout = 30 * time.Second
	client, err := kubernetes.NewForConfig(rest.AddUserAgent(rc, "autosre-agent-jobs"))
	if err != nil {
		return nil, fmt.Errorf("agent jobs: %w", err)
	}
	ns, err := leader.Namespace("", readFile)
	if err != nil {
		return nil, fmt.Errorf("agent jobs: %w", err)
	}
	spec, err := cfg.AgentSpec(ns)
	if err != nil {
		return nil, err
	}
	return agentjob.New(agentjob.Options{
		Store:          incident.NewTriageStore(db),
		Client:         client,
		Spec:           spec,
		Actor:          auth.Actor{Name: cfg.AgentActor, Class: auth.ClassLLM},
		MaxConcurrent:  cfg.AgentMaxConcurrent,
		MaxIncidentAge: cfg.AgentMaxIncidentAge,
		Interval:       cfg.AgentInterval,
		Metrics:        agentjob.NewMetrics(reg),
		Log:            log,
	})
}

// newIncidentAPI mounts the incident list, detail, triage and agent queue endpoints when any api token is set; targets is nil
// with no provider, and the agent queue answers 404 while investigation Jobs are off.
func newIncidentAPI(cfg config.Config, tokens *auth.Tokens, db incident.Beginner, targets *issue.Targets, reads *dbread.Gate,
	srv *server.Server, log *slog.Logger) error {
	if tokens.Len() == 0 {
		log.Warn("incident api disabled: no api tokens are set")
		return nil
	}
	store := incident.NewTriageStore(db)
	opts := incidentapi.Options{
		Tokens:  tokens,
		Store:   store,
		Issues:  issue.NewPGStore(db),
		Targets: targets,
		Reads:   reads,
		Metrics: incidentapi.NewMetrics(srv.Registry()),
		Log:     log,
	}
	if cfg.AgentEnabled() {
		opts.Queue, opts.AgentMaxIncidentAge, opts.AgentMaxConcurrent = store, cfg.AgentMaxIncidentAge, cfg.AgentMaxConcurrent
	}
	h, err := incidentapi.NewHandler(opts)
	if err != nil {
		return err
	}
	h.Register(srv.Handle)
	return nil
}

// newTargets builds the providers and the one allowlist both APIs check against; both are nil with no provider configured.
func newTargets(cfg config.Config) (*provider.Registry, *issue.Targets, error) {
	reg, err := newProviders(cfg)
	if err != nil || reg == nil {
		return nil, nil, err
	}
	targets, err := issue.NewTargets(reg, cfg.AllowedTargets(), cfg.PrivateTargets())
	if err != nil {
		return nil, nil, err
	}
	return reg, targets, nil
}

// readSlots caps API reads at half the pool, so the processor, triage and the issue writer always keep connections.
func readSlots(maxConns int32) int {
	return max(1, int(maxConns)/2)
}

// newIssues builds the writer and, when a token is set, the issue API; it returns nil when no provider is configured.
func newIssues(cfg config.Config, tokens *auth.Tokens, db issue.Beginner, reg *provider.Registry, targets *issue.Targets, reads *dbread.Gate,
	srv *server.Server, log *slog.Logger) (*issue.Writer, error) {
	if reg == nil {
		return nil, nil
	}
	writer, err := issue.NewWriter(issue.Options{
		Store:           issue.NewPGStore(db),
		Providers:       reg,
		Label:           cfg.IssueLabel,
		Interval:        cfg.IssueInterval,
		MaxAttempts:     cfg.IssueMaxAttempts,
		BreakerFailures: cfg.IssueBreakerFailures,
		BreakerCooldown: cfg.IssueBreakerCooldown,
		Metrics:         issue.NewMetrics(srv.Registry()),
		Log:             log,
	})
	if err != nil {
		return nil, err
	}
	if tokens.Len() == 0 {
		log.Warn("issue api disabled: no api tokens are set")
		return writer, nil
	}
	h, err := api.NewHandler(api.Options{
		Tokens:  tokens,
		Targets: targets,
		Labels:  cfg.IssueAPILabels,
		Store:   api.NewPGStore(db),
		Reads:   reads,
		Metrics: api.NewMetrics(srv.Registry()),
		Log:     log,
	})
	if err != nil {
		return nil, err
	}
	h.Register(srv.Handle)
	return writer, nil
}

// newProviders registers every configured issue provider; key errors never quote the key.
func newProviders(cfg config.Config) (*provider.Registry, error) {
	if !cfg.IssuesEnabled() {
		return nil, nil
	}
	pemBytes := []byte(cfg.GitHubPrivateKey)
	if cfg.GitHubPrivateKeyFile != "" {
		b, err := os.ReadFile(cfg.GitHubPrivateKeyFile)
		if err != nil {
			return nil, errors.New("read github_private_key_file failed")
		}
		pemBytes = b
	}
	key, err := github.ParsePrivateKey(pemBytes)
	if err != nil {
		return nil, err
	}
	gh, err := github.NewClient(github.ClientOptions{
		BaseURL:        cfg.GitHubAPIURL,
		AppID:          cfg.GitHubAppID,
		InstallationID: cfg.GitHubInstallationID,
		Key:            key,
		Timeout:        cfg.GitHubTimeout,
	})
	if err != nil {
		return nil, err
	}
	return provider.NewRegistry(gh)
}

// wikiCmd serves the wiki; it holds only the delegate token and reaches nothing but the autosre API.
func wikiCmd(ctx context.Context, args []string, stderr io.Writer) error {
	fs := flag.NewFlagSet("wiki", flag.ContinueOnError)
	fs.SetOutput(stderr)
	configPath := fs.String("config", os.Getenv(config.EnvPrefix+"CONFIG"), "YAML config file (env "+config.EnvPrefix+"CONFIG)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, err := config.Load(*configPath, os.LookupEnv)
	if err != nil {
		return err
	}
	if err := cfg.ValidateWiki(); err != nil {
		return err
	}
	log, err := cfg.Logger(os.Stdout)
	if err != nil {
		return err
	}
	token, err := cfg.WikiAPIToken()
	if err != nil {
		return err
	}
	key, err := cfg.WikiCSRFKey()
	if err != nil {
		return err
	}
	srv, err := newWiki(cfg, token, key, log)
	if err != nil {
		return err
	}
	log.Info("starting autosre wiki", "version", version, "api", cfg.WikiAPIURL)
	ln, err := net.Listen("tcp", cfg.ListenAddr)
	if err != nil {
		return fmt.Errorf("listen: %w", err)
	}
	return srv.Serve(ctx, ln)
}

// newWiki builds the wiki server; readiness does not depend on the API, so a busy autosre shows the busy page instead of no endpoints.
func newWiki(cfg config.Config, token string, csrfKey []byte, log *slog.Logger) (*server.Server, error) {
	client, err := wiki.NewClient(cfg.WikiAPIURL, token, cfg.WikiAPITimeout)
	if err != nil {
		return nil, err
	}
	csrf, err := wiki.NewCSRF(csrfKey, nil)
	if err != nil {
		return nil, err
	}
	srv := server.New(server.Options{
		Log:             log,
		Version:         version,
		ShutdownDelay:   cfg.ShutdownDelay,
		ShutdownTimeout: cfg.ShutdownTimeout,
	})
	h, err := wiki.NewHandler(wiki.Options{Client: client, CSRF: csrf, Metrics: wiki.NewMetrics(srv.Registry()), Log: log})
	if err != nil {
		return nil, err
	}
	h.Register(srv.Handle)
	return srv, nil
}

const agentUsage = `usage: autosre agent investigate [flags]

investigate reads one incident, asks the model about it and writes findings and a recommendation under the given run.
The API token is read from ` + config.EnvPrefix + `TOKEN only.
`

// agentAPITimeout bounds each API call an agent makes.
const agentAPITimeout = 30 * time.Second

// agentCmd runs one LLM task; it holds only its own actor's API token, drops every AUTOSRE_* variable from the model's environment and
// makes itself non-dumpable, so the model's shell cannot read the token from this process's /proc/<pid>/environ.
func agentCmd(ctx context.Context, args []string, stderr io.Writer) error {
	switch {
	case len(args) > 0 && slices.Contains([]string{"-h", "--help", "help"}, args[0]):
		_, _ = fmt.Fprint(stderr, agentUsage)
		return flag.ErrHelp
	case len(args) == 0 || args[0] != "investigate":
		_, _ = fmt.Fprint(stderr, agentUsage)
		return errors.New("agent needs a task: investigate")
	}
	fs := flag.NewFlagSet("agent investigate", flag.ContinueOnError)
	fs.SetOutput(stderr)
	env := func(name string) string { return os.Getenv(config.EnvPrefix + name) }
	configPath := fs.String("config", env("CONFIG"), "YAML config file (env "+config.EnvPrefix+"CONFIG)")
	runID := fs.String("run-id", env("RUN_ID"), "investigation run to write under (env "+config.EnvPrefix+"RUN_ID)")
	ref := fs.String("incident", env("INCIDENT_REF"), "incident ref (env "+config.EnvPrefix+"INCIDENT_REF)")
	apiURL := fs.String("api-url", env("API_URL"), "autosre API base URL (env "+config.EnvPrefix+"API_URL)")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("agent investigate takes no arguments, got %q", fs.Arg(0))
	}
	if err := llm.HideSecrets(); err != nil {
		return fmt.Errorf("make the agent process non-dumpable: %w", err)
	}
	cfg, err := config.Load(*configPath, os.LookupEnv)
	if err != nil {
		return err
	}
	log, err := cfg.Logger(os.Stdout)
	if err != nil {
		return err
	}
	client, err := apiclient.New(*apiURL, env("TOKEN"), agentAPITimeout)
	if err != nil {
		return fmt.Errorf("%w (set %sAPI_URL and %sTOKEN)", err, config.EnvPrefix, config.EnvPrefix)
	}
	log.Info("starting autosre agent", "version", version, "task", "investigate")
	kube, kubeErr := agentKube(ctx, cfg, log, agentjob.VaultTokenFile, agentjob.KubeCAFile)
	return agent.Investigate(ctx, agent.Options{
		API:             client,
		Runner:          newLLM(cfg),
		RunID:           strings.TrimSpace(*runID),
		Ref:             strings.TrimSpace(*ref),
		Log:             log,
		PersonaURL:      cfg.AgentPersonaURL,
		Tools:           cfg.LLMTools,
		Kube:            kube,
		KubeErr:         kubeErr,
		SiteContext:     cfg.AgentContext,
		KubeNamespace:   cfg.AgentKubeNamespace,
		KubeClusterWide: cfg.AgentKubeClusterWide,
	})
}

// agentKube gives the model a kubeconfig, kept fresh until ctx ends, when agent_kube_vault_path is set. A failure is logged and
// returned for the prompt, never fatal: the investigation goes on without cluster access.
func agentKube(ctx context.Context, cfg config.Config, log *slog.Logger, tokenFile, caFile string) (bool, string) {
	if cfg.AgentKubeVaultPath == "" {
		return false, ""
	}
	home := os.Getenv("HOME")
	if home == "" {
		home = os.TempDir()
	}
	path := filepath.Join(home, ".kube", "config")
	_, err := kubeaccess.Start(ctx, kubeaccess.Config{
		VaultAddr: os.Getenv("VAULT_ADDR"), AuthMount: os.Getenv("VAULT_K8S_MOUNT"), AuthRole: os.Getenv("VAULT_K8S_ROLE"), TokenFile: tokenFile,
		CredsPath: cfg.AgentKubeVaultPath, Namespace: cfg.AgentKubeNamespace, ClusterWide: cfg.AgentKubeClusterWide, Server: cfg.AgentKubeServer,
		CAFile: caFile, Kubeconfig: path, Log: log,
	})
	if err == nil {
		err = os.Setenv("KUBECONFIG", path)
	}
	if err != nil {
		log.Warn("cluster access unavailable; investigating without it", "err", err)
		return true, err.Error()
	}
	log.Info("cluster access configured", "kubeconfig", path)
	return true, ""
}

func newLLM(cfg config.Config) *llm.Exec {
	return &llm.Exec{
		Command:      cfg.LLMCommand,
		Model:        cfg.LLMModel,
		Timeout:      cfg.LLMTimeout,
		MaxTurns:     cfg.LLMMaxTurns,
		MaxBudgetUSD: cfg.LLMMaxBudgetUSD,
		Tools:        cfg.LLMTools,
	}
}
