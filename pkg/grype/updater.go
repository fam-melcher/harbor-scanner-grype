package grype

import (
	"context"
	"fmt"
	"log/slog"
	"sync"
	"time"
)

// dbCLI is the part of CLIRunner the updater needs.
type dbCLI interface {
	UpdateDB(ctx context.Context) error
	DBBuilt(ctx context.Context) (time.Time, error)
}

// DBUpdater refreshes the Grype vulnerability DB in-process on a schedule.
//
// `grype db update` is not atomic with respect to concurrent readers: it
// downloads into a staging directory but then deletes the live DB before
// renaming the staged one into place (grype/db/v6/installation/curator.go,
// replaceDB). The updater therefore takes exclusive access through the
// Gate, so no scan sees a missing DB.
type DBUpdater struct {
	CLI      dbCLI
	Gate     *Gate         // nil: no coordination with scans
	Interval time.Duration // <= 0: only the startup update runs
	Timeout  time.Duration // bounds waiting for the gate plus the update; default 15m
	Logger   *slog.Logger  // nil: slog.Default()

	mu    sync.RWMutex
	built time.Time
}

// NewDBUpdater returns an updater seeded with the DB build time known at
// startup (zero if there is no DB yet).
func NewDBUpdater(cli dbCLI, gate *Gate, interval time.Duration, built time.Time, log *slog.Logger) *DBUpdater {
	return &DBUpdater{CLI: cli, Gate: gate, Interval: interval, built: built, Logger: log}
}

// BuiltAt returns the build time of the current DB, zero if unknown.
func (u *DBUpdater) BuiltAt() time.Time {
	u.mu.RLock()
	defer u.mu.RUnlock()
	return u.built
}

// Update runs one `grype db update` under exclusive access and, on
// success, refreshes the cached build time.
func (u *DBUpdater) Update(ctx context.Context) error {
	timeout := u.Timeout
	if timeout <= 0 {
		timeout = 15 * time.Minute
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	if u.Gate != nil {
		release, err := u.Gate.AcquireExclusive(ctx)
		if err != nil {
			return fmt.Errorf("wait for running scans: %w", err)
		}
		defer release()
	}
	if err := u.CLI.UpdateDB(ctx); err != nil {
		return err
	}
	built, err := u.CLI.DBBuilt(ctx)
	if err != nil {
		return err
	}
	u.mu.Lock()
	u.built = built
	u.mu.Unlock()
	return nil
}

func (u *DBUpdater) logger() *slog.Logger {
	if u.Logger != nil {
		return u.Logger
	}
	return slog.Default()
}

func (u *DBUpdater) updateAndLog(ctx context.Context) {
	log := u.logger()
	start := time.Now()
	if err := u.Update(ctx); err != nil {
		log.Error("grype db update failed", "error", err.Error(), "duration", time.Since(start).String(),
			"db_built_at", formatBuilt(u.BuiltAt()))
		return
	}
	log.Info("grype db update finished", "db_built_at", formatBuilt(u.BuiltAt()), "duration", time.Since(start).String())
}

func formatBuilt(t time.Time) string {
	if t.IsZero() {
		return "unknown"
	}
	return t.UTC().Format(time.RFC3339)
}

// Run blocks until ctx ends. It updates once immediately if no DB is
// present, then every Interval (when positive).
func (u *DBUpdater) Run(ctx context.Context) {
	if u.BuiltAt().IsZero() {
		u.logger().Info("no grype db present; updating at startup")
		u.updateAndLog(ctx)
	}
	if u.Interval <= 0 {
		return
	}
	ticker := time.NewTicker(u.Interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			u.updateAndLog(ctx)
		}
	}
}
