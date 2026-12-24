# Fork notes

This is a fork of [TechPrototyper/harbor-scanner-grype](https://github.com/TechPrototyper/harbor-scanner-grype)
at commit `50c86a8`. It carries five behavioural patches, six report-mapping fixes for upstream bugs, a pinned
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
5. **Fix state in `status`** (v0.4.0, `SCANNER_STATUS_FROM_FIX`, default on). Harbor 2.15 stores each
   finding once per (cve_id, scanner, package, package_version) and, on a later scan, updates the
   record only when `severity` or `status` changed (`src/pkg/scan/postprocessors/report_converters.go`).
   A fix that appears later, or a corrected fix version, therefore never reaches Harbor while the
   severity stays the same. The adapter sets each item's `status` from Grype's fix info, which changes
   whenever the fix state or the selected fix version does: `fixed in <version>` (state `fixed` with a
   selected version), `not fixed`, `won't fix`, otherwise `unknown`. Harbor shows it in the Status column.
6. **SBOM generation** (v0.4.0, `SCANNER_SBOM_ENABLED`, default on). Implements the `sbom` capability of
   the pluggable scanner spec v1.2 for Harbor 2.11+ ("Generate SBOM"). Metadata lists a `vulnerability`
   and an `sbom` capability (produces `application/vnd.security.sbom.report+json; version=1.0`,
   `additional_attributes.sbom_media_types` = SPDX and CycloneDX JSON). A scan request may enable
   `vulnerability`, `sbom` (`parameters.sbom_media_types`), or both; without `enabled_capabilities` it
   is a vulnerability scan. SBOMs come from `syft registry:<ref> -o spdx-json|cyclonedx-json=<tmp>` with
   the same registry env, 0600 temp file, scan slot and timeout as the Syft mode; with
   `SCANNER_SYFT_INCLUDE_OWNED_BINARIES=true` the same owned-binary setting applies. The report is
   fetched with `Accept: application/vnd.security.sbom.report+json; version=1.0` and
   `?sbom_media_type=<type>` and is `{generated_at, artifact, scanner, media_type, sbom}`.
   Harbor itself currently only asks for SPDX.

## Upstream bugs fixed

Report-mapping bugs in `pkg/grype/mapper.go`, present upstream, fixed here (v0.3.0, item 4 in v0.4.0):

1. **Wrong fix version.** Upstream reports the first `fix.versions` entry, which is the oldest
   branch's fix: a Java 21 `openjdk` package showed 17.0.21.1. The adapter now reports Grype's own
   `matchDetails[].fix.suggestedVersion` (the smallest fix above the installed version, computed by
   Grype for every ecosystem), the first non-empty one across the match details, and falls back to
   the first entry when there is none (v0.5.2; earlier versions carried their own comparators).
2. **Empty CVSS3 column.** Harbor's portal renders that column from `vendor_attributes.CVSS`
   (Trivy's `{source: {V3Score, V3Vector, V2Score, V2Vector}}`), not from `preferred_cvss`. Both
   are now written.
3. **Empty CWE IDs.** A vulnerability without CWE produced `cwe_ids: [""]`; empty IDs are dropped.
4. **Missing CVSS on distro findings.** Distro namespaces such as `ubuntu:distro:ubuntu:26.04` have an
   empty `vulnerability.cvss`; the score sits in `relatedVulnerabilities[]`. When a finding has no
   3.x/2.x score of its own, `preferred_cvss` and `vendor_attributes.CVSS` now fall back to the related
   vulnerabilities' CVSS, the `nvd:cpe` namespace first (v0.4.0).
5. **Empty descriptions on distro findings** (v0.5.0). Distro namespaces (`alpine:distro`,
   `ubuntu:distro`) have an empty `vulnerability.description`; the text is in
   `relatedVulnerabilities[]`. The description now falls back to the related one, `nvd:cpe` first,
   then any non-empty.
6. **Readable CVSS source keys** (v0.5.0). Harbor prints each key of `vendor_attributes.CVSS` in the
   CVSS3 column. A small table maps known sources (`134c704f-9b21-4f2e-91b3-4a467353bcc0` to
   `cisa-adp`, `nvd@nist.gov` or empty to `nvd`, `secalert_us@oracle.com` to `oracle`,
   `secalert@redhat.com` to `redhat`, `security@ubuntu.com` to `ubuntu`,
   `cve_disclosure@tech.gov.sg` to `govtech-sg`, `security-advisories@github.com` to `github`,
   `cve@mitre.org` to `mitre`, `disclosure@vulncheck.com` to `vulncheck`); other UUIDs are `cna`;
   other e-mail addresses become the registrable domain's label. If two sources share a key, the
   first keeps it.

7. **CWE IDs** (v0.5.1). Grype writes `vulnerability.cwes[]` as `{cve, cwe, source, type}`; the model
   decoded `id`, so every CWE ID was empty. The model reads `cwe`; repeated IDs are reported once.

Changes from the upstream review (v0.5.1): CVSS sources outside the table of known sources keep
their full name as key instead of a shortened label, so two sources can no longer share a key.
(v0.5.1 also refined the adapter's own version comparators; v0.5.2 removed them.)

Scheduling (v0.5.1): a job that gets no scan slot within `SCANNER_QUEUE_TIMEOUT` (default 30m)
fails; a canceled wait never takes a slot. The scan and every SBOM of a job share one deadline
(`SCANNER_SCAN_TIMEOUT`). With `SCANNER_GRYPE_DB_AUTO_UPDATE` on, scans run one at a time. Without
a DB at startup the adapter downloads it before serving and exits if that fails. A pending SBOM
report's `Location` keeps `sbom_media_type`.
SPDX and CycloneDX for one job come from a single Syft catalog; a `null` SBOM fails the job.

Changes in v0.5.2: fix-version selection uses Grype's `suggestedVersion` (see upstream bug 1); the
adapter's own version comparators of v0.3.0 to v0.5.1 are removed. Grype's rule is "smallest fix
above the installed version", so a package newer than every listed fix of its own line gets the
next line's fix. `suggestedVersion` needs Grype v0.89 or later; with an older binary
(`SCANNER_GRYPE_PATH`) the first `fix.versions` entry is reported again. v0.5.3 adds a test on real
Grype v0.122.1 output.

Changes in v0.5.4: when duplicates merge, a later match with a better fix source supplies the fix.
With CPE matching on (`GRYPE_MATCH_JAVA_USING_CPES=true`), Grype reports an NVD match without a fix
next to the GHSA match with one; when the NVD match came first, the item showed no fix. Seen in
Harbor on `jenkins/jenkins:2.440-jdk17` (script-security CVE-2026-57280/57281, structs
CVE-2024-39458). With Grype's default matching, 394 merges over 13 real images all carried the same
fix, so nothing changes there.

Changes in v0.5.5 (the rework of upstream PR #3 after review): a CVSS score Grype reports without a
source (GitHub advisory and distro scores) is keyed by the namespace of its record (`ghsa`, the
distro name, `nvd`, else `grype`) instead of `nvd`. A finding without a 3.x score of its own takes
the CVSS of one record: the related record with the reported CVE, so an advisory relating several
CVEs (ALAS, ELSA) no longer mixes in other CVEs' scores, description or CWEs. Duplicates merge to
the better score (3.x over 2.x over none, then the higher one). Over 16 real scans, 1847 CVSS
attributes, 12 descriptions and 12 CWE lists change; with CPE matching, guava CVE-2026-102554 in
Jenkins and Keycloak gets its 5.9 score. Merged duplicates also take the higher severity, so a
Harbor policy on severity does not depend on match order, and fill an empty layer; with CPE
matching three Jenkins findings get the GHSA fix version. An unscored CVE takes score and text
from one advisory Grype relates to it, never when another CVE is related. CNAs NVD lists by UUID
(Red Hat SADP, glibc, systemd, PostgreSQL, ...) get a readable key.

Harbor keeps description, CWE IDs and the CVSS attribute of a stored finding from its first scan;
rescans update only severity, status and fix version, so these changes show for new findings.

Changes in v0.5.6: Grype v0.124.0, Syft v1.58.0 and Go 1.27.5 (builder image and `go.mod`, so the
CI tests run on the same Go). The mapper is unchanged. Scanned with the same day's DB, 8 real images
(Debian, Alpine, Ubuntu, Python, Temurin, PostgreSQL, Jenkins, this adapter) give the same findings,
fix versions, severities, CVSS and CWEs as with v0.5.5, and so do 6 of them on the Syft path
(`SCANNER_SYFT_INCLUDE_OWNED_BINARIES=true`); only the link order of a few Go stdlib findings
differs.

Known limit: CVSS v4-only findings (e.g. CVE-2026-4738) show no score. Harbor 2.15.4's report model
(`preferred_cvss`) and portal only know CVSS v3 and v2, and v4 is deliberately not put into v3 fields.

The Dockerfile builds with Go 1.27.5 on a distroless nonroot base and pins Grype and Syft to releases;
`.github/workflows/image.yml` publishes a signed multi-arch image to GHCR on `v*` tags.
