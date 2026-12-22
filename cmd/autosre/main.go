// Command autosre turns alerts into deduplicated, sanitised issues.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"sync"
	"syscall"

	"github.com/IUCLabs/golib/pg"

	"github.com/IUCLabs/autosre/internal/config"
	"github.com/IUCLabs/autosre/internal/inbox"
	"github.com/IUCLabs/autosre/internal/incident"
	"github.com/IUCLabs/autosre/internal/server"
	"github.com/IUCLabs/autosre/migrations"
)

var version = "dev"

const usage = `usage: autosre <command> [flags]

commands:
  serve     run the HTTP server (probes, metrics, alert intake) after migrating the database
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
		Cooldown: cfg.IncidentCooldown,
		Interval: cfg.IncidentInterval,
		Metrics:  incident.NewMetrics(srv.Registry()),
		Log:      log,
	})
	if err != nil {
		return err
	}

	// Leader election (phase 2.6) will gate the poller; until then every replica polls. The processor is replica-safe as is.
	bgCtx, stopBg := context.WithCancel(ctx)
	var wg sync.WaitGroup
	wg.Go(func() { poller.Run(bgCtx) })
	wg.Go(func() { processor.Run(bgCtx) })
	defer wg.Wait()
	defer stopBg()
	return srv.Serve(ctx, ln)
}
