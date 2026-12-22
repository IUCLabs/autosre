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
	"syscall"

	"github.com/IUCLabs/golib/pg"

	"github.com/IUCLabs/autosre/internal/config"
	"github.com/IUCLabs/autosre/internal/server"
	"github.com/IUCLabs/autosre/migrations"
)

var version = "dev"

const usage = `usage: autosre <command> [flags]

commands:
  serve     run the HTTP server (probes, metrics) after migrating the database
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
	return srv.Serve(ctx, ln)
}
