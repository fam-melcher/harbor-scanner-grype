# Fork notes

This is a fork of [TechPrototyper/harbor-scanner-grype](https://github.com/TechPrototyper/harbor-scanner-grype)
at commit `50c86a8`. It carries three behavioural patches, a pinned image build, and nothing else.

## Patches

1. **In-process DB updater.** The adapter runs `grype db update` itself (same binary and
   environment as scans, including `GRYPE_DB_CACHE_DIR`) every `SCANNER_GRYPE_DB_UPDATE_INTERVAL`
   (default 6h, `0` disables) and once at startup if no DB is present. Scans keep
   `GRYPE_DB_AUTO_UPDATE=false`. This removes the need for a cron job or sidecar to keep the DB fresh.
2. **Concurrency limit.** `SCANNER_MAX_CONCURRENT` (default 2) bounds parallel grype processes;
   extra jobs stay pending and Harbor keeps polling. `grype db update` is not atomic for concurrent
   readers (it deletes the live DB directory before renaming the staged one into place, see
   `grype/db/v6/installation/curator.go`, `replaceDB`), so the update takes exclusive access: it
   waits for running scans, and new scans wait for it. A waiting update blocks new scans so it
   cannot be starved, and every wait is bounded by a context or timeout.
3. **Live DB timestamp.** `harbor.scanner-adapter/vulnerability-database-updated-at` in the
   metadata endpoint reports the current DB build time, refreshed after each successful update,
   instead of the value read at startup.

The Dockerfile builds with Go 1.26 on a distroless nonroot base and pins Grype to a release;
`.github/workflows/image.yml` publishes a signed multi-arch image to GHCR on `v*` tags.
