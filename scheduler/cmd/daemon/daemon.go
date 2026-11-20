// Package daemon is the "nexus daemon" subcommand: the runner, the REST API and the MCP
// endpoint in one process, meant to run as a systemd user service.
package daemon

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime/debug"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	"nexus/internal/config"
	"nexus/internal/domain"
	"nexus/internal/infra/gufo"
	"nexus/internal/infra/httpapi"
	"nexus/internal/infra/machine"
	mcpapi "nexus/internal/infra/mcp"
	"nexus/internal/infra/notify"
	"nexus/internal/infra/results"
	"nexus/internal/infra/sqlite"
	"nexus/internal/infra/steprun"
	"nexus/internal/service"
)

// NewCmd returns the daemon subcommand. load yields the configuration and its path.
func NewCmd(version string, load func() (*config.Config, string, error)) *cobra.Command {
	return &cobra.Command{
		Use:   "daemon",
		Short: "Run the queue: the runner, the REST API and the MCP endpoint",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, path, err := load()
			if err != nil {
				return err
			}
			if err := cfg.Validate(path); err != nil {
				return err
			}
			ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
			defer stop()
			return Run(ctx, cfg, version)
		},
	}
}

func logger(level string) *slog.Logger {
	var lv slog.Level
	if err := lv.UnmarshalText([]byte(level)); err != nil {
		lv = slog.LevelInfo
	}
	return slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: lv}))
}

// Run starts every subsystem and blocks until ctx is cancelled or the HTTP server fails.
// Exported so tests can call it with a cancellable context.
func Run(ctx context.Context, cfg *config.Config, version string) error {
	log := logger(cfg.LogLevel)
	slog.SetDefault(log)

	if err := os.MkdirAll(filepath.Dir(cfg.DB), 0o700); err != nil {
		return fmt.Errorf("create data directory: %w", err)
	}
	// One daemon per database. The kernel drops the lock when its holder dies, so a stale
	// lock file never blocks a start.
	lock, err := os.OpenFile(cfg.DB+".lock", os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return fmt.Errorf("open lock file: %w", err)
	}
	defer func() { _ = lock.Close() }()
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return errors.New("another nexus daemon is using this database")
	}
	_ = lock.Truncate(0)
	_, _ = lock.WriteAt([]byte(fmt.Sprintf("%d\n", os.Getpid())), 0)

	store, err := sqlite.Open(cfg.DB)
	if err != nil {
		return fmt.Errorf("open store: %w", err)
	}
	defer func() { _ = store.Close() }()

	var mach domain.Machine
	switch cfg.Machine.Adapter {
	case "fake":
		mach, err = machine.NewFake(cfg.Machine.FakeRoot)
	default:
		mach, err = machine.NewSSH(machine.SSHConfig{Wrapper: cfg.Machine.SSHWrapper, Unit: cfg.Machine.Unit, Backup: cfg.Machine.Backup,
			Service: cfg.Machine.Service, Timeout: cfg.Machine.CommandTimeout})
	}
	if err != nil {
		return fmt.Errorf("config: %w", err)
	}

	var deliver domain.Notifier = notify.Discard{}
	switch {
	case cfg.Ntfy.SinkFile != "":
		deliver = notify.NewSink(cfg.Ntfy.SinkFile)
	case cfg.NtfyURL() != "":
		deliver = notify.NewNtfy(cfg.NtfyURL())
	default:
		log.Warn("no ntfy URL configured (ntfy.url_file or ntfy.url): nothing will be posted")
	}
	outbox := notify.NewOutbox(store.DB(), deliver, log)

	svc, runner := service.New(service.Config{
		Policy: cfg.Policy(), BaselineSHA: cfg.Baseline.UnitSHA256, BaselineSlots: cfg.Baseline.TotalSlots, BaselineNCtx: cfg.Baseline.NCtx,
		ResultsRoot: cfg.ResultsRoot, HealthTimeout: cfg.Server.HealthTimeout, HealthPoll: cfg.Server.HealthPoll,
		GuardPoll: cfg.Runner.GuardPoll, IdlePoll: cfg.Runner.IdlePoll, GuardMaxReadFailures: cfg.Runner.GuardMaxReadFailures,
		MaxResumes: cfg.Runner.MaxResumes,
	}, service.Deps{Store: store, Machine: mach, Server: gufo.New(cfg.Server.BaseURL, cfg.Server.HealthPath), Notifier: outbox,
		Steps: steprun.Runner{}, Spans: results.Reader{}, Log: log})

	mux := http.NewServeMux()
	httpapi.Register(mux, svc, store, version)
	mcpHandler := mcpapi.NewHandler(svc, version)
	mux.Handle("/mcp", mcpHandler)

	ln, err := net.Listen("tcp", cfg.Listen)
	if err != nil {
		return fmt.Errorf("listen on %s: %w", cfg.Listen, err)
	}
	srv := &http.Server{
		Handler:           httpapi.WithMiddleware(mux, log),
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       60 * time.Second,
		ReadHeaderTimeout: 5 * time.Second,
	}
	srvErr := make(chan error, 1)
	go func() { srvErr <- srv.Serve(ln) }()
	log.Info("nexus daemon started", "listen", ln.Addr().String(), "version", version, "machine", cfg.Machine.Adapter)

	// Each subsystem gets its own context so the shutdown can be ordered.
	outboxCtx, outboxCancel := context.WithCancel(context.Background())
	defer outboxCancel()
	outboxDone := make(chan struct{})
	go func() { outbox.Run(outboxCtx, time.Minute); close(outboxDone) }()

	runnerCtx, runnerCancel := context.WithCancel(context.Background())
	defer runnerCancel()
	runnerDone := make(chan struct{})
	go func() { runner.Run(runnerCtx); close(runnerDone) }()

	// Start-up (migrations, API schemas) leaves garbage behind; hand it back to the system
	// once, so the idle daemon stays small.
	debug.FreeOSMemory()

	select {
	case <-ctx.Done():
	case err := <-srvErr:
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Error("http server failed", "error", err)
		}
	}
	log.Info("shutting down: the runner stops the current step and restores the baseline")

	// 1. Drain HTTP. 2. Close MCP sessions. 3. Stop the runner and wait for its restore.
	// 4. Deliver what is left in the outbox. 5. The store closes via defer.
	httpCtx, httpCancel := context.WithTimeout(context.Background(), 10*time.Second)
	if err := srv.Shutdown(httpCtx); err != nil {
		log.Error("http shutdown", "error", err)
	}
	if err := mcpHandler.Shutdown(httpCtx); err != nil {
		log.Error("mcp shutdown", "error", err)
	}
	httpCancel()
	runnerCancel()
	t := time.NewTimer(cfg.Runner.ShutdownTimeout)
	defer t.Stop()
	select {
	case <-runnerDone:
	case <-t.C:
		log.Warn("shutdown timeout waiting for the runner")
	}
	flushCtx, flushCancel := context.WithTimeout(context.Background(), 10*time.Second)
	outbox.Flush(flushCtx)
	flushCancel()
	outboxCancel()
	<-outboxDone
	log.Info("nexus daemon stopped")
	return nil
}
