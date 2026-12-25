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
	"sync"
	"syscall"

	"github.com/IUCLabs/golib/pg"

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
	if err := newIncidentAPI(tokens, pool, targets, reads, srv, log); err != nil {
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

	// Leader election (phase 2.11) will gate the pollers and writer; until then every replica runs them. All are replica-safe as is.
	bgCtx, stopBg := context.WithCancel(ctx)
	var wg sync.WaitGroup
	wg.Go(func() { poller.Run(bgCtx) })
	wg.Go(func() { processor.Run(bgCtx) })
	wg.Go(func() { issuePoller.Run(bgCtx) })
	if writer != nil {
		wg.Go(func() { writer.Run(bgCtx) })
	}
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

// newIncidentAPI mounts the incident list, detail and triage endpoints when any api token is set; targets is nil with no provider.
func newIncidentAPI(tokens *auth.Tokens, db incident.Beginner, targets *issue.Targets, reads *dbread.Gate, srv *server.Server, log *slog.Logger) error {
	if tokens.Len() == 0 {
		log.Warn("incident api disabled: no api tokens are set")
		return nil
	}
	h, err := incidentapi.NewHandler(incidentapi.Options{
		Tokens:  tokens,
		Store:   incident.NewTriageStore(db),
		Issues:  issue.NewPGStore(db),
		Targets: targets,
		Reads:   reads,
		Metrics: incidentapi.NewMetrics(srv.Registry()),
		Log:     log,
	})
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
		Store:       issue.NewPGStore(db),
		Providers:   reg,
		Label:       cfg.IssueLabel,
		Interval:    cfg.IssueInterval,
		MaxAttempts: cfg.IssueMaxAttempts,
		Metrics:     issue.NewMetrics(srv.Registry()),
		Log:         log,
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
