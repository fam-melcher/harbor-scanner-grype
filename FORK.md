# Fork notes

This is a fork of [TechPrototyper/harbor-scanner-grype](https://github.com/TechPrototyper/harbor-scanner-grype)
at commit `50c86a8`. It carries four behavioural patches, three report-mapping fixes for upstream bugs, a pinned
image build, and nothing else.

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
4. **Optional Syft cataloging.** By default Grype (through its embedded Syft) drops binaries whose
   files are owned by an OS package (`package.exclude-binary-overlap-by-ownership`), so e.g. a Go
   binary shipped by an Alpine package (`/usr/bin/tz` from the `tz` package) yields no Go stdlib
   findings. Grype has no setting for this, so with `SCANNER_SYFT_INCLUDE_OWNED_BINARIES=true`
   the adapter runs `syft registry:<ref> -o syft-json=<tmp>` with
   `SYFT_PACKAGE_EXCLUDE_BINARY_OVERLAP_BY_OWNERSHIP=false`, then `grype sbom:<tmp>`. Registry
   credentials and TLS/HTTP options reach Syft only via `SYFT_REGISTRY_*` environment variables;
   the SBOM temp file is 0600 and always removed. Both steps hold one scan slot under one timeout.
   Syft's `golang.capture-symbols` (`SYFT_GOLANG_CAPTURE_SYMBOLS`, Syft 1.57) is deliberately not
   enabled: with symbols, Grype matches Go findings per function and drops stdlib/x/sys findings the
   binary does not call (verified on `tz`: 3 findings without symbols, 0 with `extended-stdlib`).
   Default off: behaviour is unchanged.

## Upstream bugs fixed

Report-mapping bugs in `pkg/grype/mapper.go`, present upstream, fixed here (v0.3.0):

1. **Wrong fix version.** Upstream reports the first `fix.versions` entry, which is the oldest
   branch's fix: a Java 21 `openjdk` package showed 17.0.21.1. The adapter now evaluates
   `matchDetails[].found.versionConstraint` against the installed version and returns the fix that
   closes the matching segment (21.0.13.1). Without a usable constraint it takes the smallest fix
   above the installed version on the same major, else the first entry. Single-entry lists are
   unchanged.
2. **Empty CVSS3 column.** Harbor's portal renders that column from `vendor_attributes.CVSS`
   (Trivy's `{source: {V3Score, V3Vector, V2Score, V2Vector}}`), not from `preferred_cvss`. Both
   are now written.
3. **Empty CWE IDs.** A vulnerability without CWE produced `cwe_ids: [""]`; empty IDs are dropped.

The Dockerfile builds with Go 1.26 on a distroless nonroot base and pins Grype and Syft to releases;
`.github/workflows/image.yml` publishes a signed multi-arch image to GHCR on `v*` tags.
