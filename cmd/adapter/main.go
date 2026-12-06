// Command adapter serves the Harbor Pluggable Scanner Adapter API backed
// by the Grype CLI.
package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/TechPrototyper/harbor-scanner-grype/internal/config"
	"github.com/TechPrototyper/harbor-scanner-grype/pkg/api"
	"github.com/TechPrototyper/harbor-scanner-grype/pkg/grype"
	"github.com/TechPrototyper/harbor-scanner-grype/pkg/harbor"
	"github.com/TechPrototyper/harbor-scanner-grype/pkg/job"
)

func main() {
	cfg, err := config.Load(os.Getenv)
	if err != nil {
		fmt.Fprintf(os.Stderr, "config: %v\n", err)
		os.Exit(1)
	}

	logger := slog.New(slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{Level: logLevel(cfg.LogLevel)}))
	logger.Info("starting", "max_concurrent", cfg.MaxConcurrent, "db_update_interval", cfg.DBUpdateInterval.String(), "addr", cfg.Addr, "grype", cfg.GrypePath, "log_level", cfg.LogLevel, "syft_include_owned_binaries", cfg.SyftIncludeOwned, "status_from_fix", cfg.StatusFromFix, "sbom_enabled", cfg.SBOMEnabled)

	store := job.NewMemoryStore()
	runner := grype.NewCLIRunner(grype.CLIOptions{
		Path:            cfg.GrypePath,
		Timeout:         cfg.ScanTimeout,
		InsecureSkipTLS: cfg.InsecureSkipTLS,
		UseHTTP:         cfg.UseHTTP,
		DBAutoUpdate:    cfg.DBAutoUpdate,

		SyftIncludeOwned: cfg.SyftIncludeOwned,
		SyftPath:         cfg.SyftPath,
	})

	scanner := harbor.Scanner{Name: "Grype", Vendor: "Anchore"}
	version, dbBuilt, err := runner.Version(context.Background())
	if err != nil {
		logger.Warn("grype version unavailable", "error", err.Error())
	} else {
		scanner.Version = version
		logger.Info("grype ready", "version", version)
	}

	// Recent Grype releases omit the DB from `grype version`; ask the DB itself.
	if built, err := runner.DBBuilt(context.Background()); err == nil {
		dbBuilt = built
	}
	if !dbBuilt.IsZero() {
		logger.Info("grype db present", "db_built_at", dbBuilt.UTC().Format(time.RFC3339))
	} else {
		logger.Warn("grype db build time unavailable")
	}
	maxConcurrent := cfg.MaxConcurrent
	if cfg.DBAutoUpdate && maxConcurrent > 1 {
		// With per-scan updates every scan may replace the shared DB, and
		// grype deletes the live DB before moving the new one in place.
		logger.Warn("SCANNER_GRYPE_DB_AUTO_UPDATE is on: running one scan at a time", "max_concurrent", cfg.MaxConcurrent)
		maxConcurrent = 1
	}
	gate := grype.NewGate(maxConcurrent)
	updater := grype.NewDBUpdater(runner, gate, cfg.DBUpdateInterval, dbBuilt, logger)

	handler := api.New(api.Options{
		Scanner:       scanner,
		RefreshAfter:  15,
		DBUpdatedAt:   updater.BuiltAt,
		Gate:          gate,
		QueueTimeout:  cfg.QueueTimeout,
		JobTimeout:    runner.Opts.Timeout, // the effective scan timeout (default 5m when unset)
		SBOMEnabled:   cfg.SBOMEnabled,
		MapperOptions: grype.MapperOptions{PreferCVE: cfg.PreferCVE, StatusFromFix: cfg.StatusFromFix},
		Logger:        logger,
	}, store, runner)

	if cfg.JobTTL > 0 && cfg.CleanupInterval > 0 {
		go runCleanupTicker(cfg.CleanupInterval, func() int { return store.Cleanup(cfg.JobTTL) }, logger)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	// Without a DB, download it before accepting scans; a scan would fail.
	if dbBuilt.IsZero() {
		logger.Info("no grype db present; updating before accepting scans")
		if err := updater.Update(ctx); err != nil {
			logger.Error("initial grype db update failed", "error", err.Error())
			os.Exit(1)
		}
	}
	go updater.Run(ctx)

	server := &http.Server{Addr: cfg.Addr, Handler: handler}
	errCh := make(chan error, 1)
	go func() { errCh <- server.ListenAndServe() }()

	select {
	case <-ctx.Done():
		logger.Info("shutdown signal received")
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if err := server.Shutdown(shutdownCtx); err != nil {
			logger.Error("graceful shutdown failed; forcing close", "error", err.Error())
			_ = server.Close()
		}
	case err := <-errCh:
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			logger.Error("server error", "error", err.Error())
			os.Exit(1)
		}
	}
	logger.Info("stopped")
}

// logLevel maps SCANNER_LOG_LEVEL (validated by config) to a slog level.
func logLevel(level string) slog.Level {
	switch level {
	case "debug":
		return slog.LevelDebug
	case "warn":
		return slog.LevelWarn
	case "error":
		return slog.LevelError
	default:
		return slog.LevelInfo
	}
}

// runCleanupTicker removes expired Finished/Failed jobs every interval.
func runCleanupTicker(interval time.Duration, cleanup func() int, log *slog.Logger) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for range ticker.C {
		if removed := cleanup(); removed > 0 {
			log.Info("cleaned up jobs", "removed", removed)
		}
	}
}
