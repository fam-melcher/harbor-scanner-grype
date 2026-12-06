// Package api implements the HTTP surface of the Harbor Pluggable
// Scanner Adapter API v1.0 on top of job.Store and grype.Runner.
package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/TechPrototyper/harbor-scanner-grype/pkg/grype"
	"github.com/TechPrototyper/harbor-scanner-grype/pkg/harbor"
	"github.com/TechPrototyper/harbor-scanner-grype/pkg/job"
)

// BasePath is the prefix Harbor calls.
const BasePath = "/api/v1"

// maxBodyBytes bounds POST /scan request bodies (1 MiB).
const maxBodyBytes = 1 << 20

// Options for the server.
type Options struct {
	Scanner       harbor.Scanner   // name/vendor/version reported in metadata and reports
	RefreshAfter  int              // seconds for the Refresh-After header on 302 (default 15)
	DBUpdatedAt   func() time.Time // for the metadata property, called per request; nil -> property omitted
	Gate          *grype.Gate      // bounds concurrent scans and yields to DB updates; nil -> unbounded
	QueueTimeout  time.Duration    // longest wait for a scan slot before the job fails; 0 -> no limit
	JobTimeout    time.Duration    // limit for the whole job (scan and every SBOM); 0 -> each step only has the runner's own limit
	MapperOptions grype.MapperOptions
	SBOMEnabled   bool         // advertise and accept the sbom capability
	Logger        *slog.Logger // nil -> slog.Default()
}

// Server wires handlers, store and runner. Scans run in goroutines:
// POST /scan creates a Pending job, starts the scan, and returns 202.
type Server struct {
	opts   Options
	store  job.Store
	runner grype.Runner
	mux    *http.ServeMux
}

// New builds a Server. Routes (all under BasePath):
//
//	GET  /metadata          -> 200 MimeTypeMetadata
//	POST /scan              -> 202 MimeTypeScanResponse | 400 bad json | 422 unsupported artifact mime
//	GET  /scan/{id}/report  -> 302 (+Location, Refresh-After) while Pending/Running
//	                           200 report (Content-Type = negotiated) when Finished
//	                           500 MimeTypeError when Failed
//	                           404 MimeTypeError when unknown
//	                           400 MimeTypeError when Accept is unsupported
//
// and GET /healthz -> 200 "ok" (outside BasePath). Accept negotiation:
// "", "*/*" and MimeTypeSecurityVulnReport -> MimeTypeSecurityVulnReport;
// MimeTypeLegacyVulnReport -> MimeTypeLegacyVulnReport; anything else -> 400.
// Multiple comma-separated Accept values: first supported one wins.
func New(opts Options, store job.Store, runner grype.Runner) *Server {
	if opts.RefreshAfter <= 0 {
		opts.RefreshAfter = 15
	}
	if opts.Logger == nil {
		opts.Logger = slog.Default()
	}
	s := &Server{opts: opts, store: store, runner: runner, mux: http.NewServeMux()}
	s.mux.HandleFunc("GET "+BasePath+"/metadata", s.handleMetadata)
	s.mux.HandleFunc("POST "+BasePath+"/scan", s.handleScan)
	s.mux.HandleFunc("GET "+BasePath+"/scan/{id}/report", s.handleReport)
	s.mux.HandleFunc("/healthz", s.handleHealthz)
	return s
}

// ServeHTTP makes Server an http.Handler.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mux.ServeHTTP(w, r)
}

// Metadata assembles the /metadata document.
func (s *Server) Metadata() harbor.ScannerAdapterMetadata {
	props := map[string]string{
		harbor.PropScannerType:               harbor.ScannerTypeOSPackageVuln,
		harbor.PropRegistryAuthorizationType: "Bearer",
	}
	if s.opts.DBUpdatedAt != nil {
		if t := s.opts.DBUpdatedAt(); !t.IsZero() {
			props[harbor.PropVulnDBUpdatedAt] = t.UTC().Format(time.RFC3339)
		}
	}
	consumes := []string{harbor.MimeTypeOCIArtifact, harbor.MimeTypeDockerArtifact}
	caps := []harbor.Capability{{
		Type:              harbor.CapabilityVulnerability,
		ConsumesMimeTypes: consumes,
		ProducesMimeTypes: []string{harbor.MimeTypeSecurityVulnReport, harbor.MimeTypeLegacyVulnReport},
	}}
	if s.opts.SBOMEnabled {
		caps = append(caps, harbor.Capability{
			Type:                 harbor.CapabilitySBOM,
			ConsumesMimeTypes:    consumes,
			ProducesMimeTypes:    []string{harbor.MimeTypeSBOMReport},
			AdditionalAttributes: &harbor.CapabilityAttrs{SBOMMediaTypes: []string{harbor.MediaTypeSPDX, harbor.MediaTypeCycloneDX}},
		})
	}
	return harbor.ScannerAdapterMetadata{Scanner: s.opts.Scanner, Capabilities: caps, Properties: props}
}

func (s *Server) handleHealthz(w http.ResponseWriter, _ *http.Request) {
	w.WriteHeader(http.StatusOK)
	io.WriteString(w, "ok")
}

func (s *Server) handleMetadata(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, harbor.MimeTypeMetadata, s.Metadata())
}

func (s *Server) handleScan(w http.ResponseWriter, r *http.Request) {
	data, err := io.ReadAll(io.LimitReader(r.Body, maxBodyBytes+1))
	if err != nil {
		s.writeError(w, http.StatusBadRequest, "read scan request: "+err.Error())
		return
	}
	if len(data) > maxBodyBytes {
		s.writeError(w, http.StatusRequestEntityTooLarge, fmt.Sprintf("scan request body exceeds %d bytes", maxBodyBytes))
		return
	}
	var req harbor.ScanRequest
	if err := json.Unmarshal(data, &req); err != nil {
		s.writeError(w, http.StatusBadRequest, "scan request: "+err.Error())
		return
	}
	mime := req.Artifact.MimeType
	if mime == "" {
		mime = harbor.MimeTypeOCIArtifact // Harbor sometimes omits it
	}
	if mime != harbor.MimeTypeOCIArtifact && mime != harbor.MimeTypeDockerArtifact {
		s.writeError(w, http.StatusUnprocessableEntity, fmt.Sprintf("unsupported artifact mime type %q", req.Artifact.MimeType))
		return
	}
	if req.Artifact.Repository == "" || req.Artifact.Digest == "" {
		s.writeError(w, http.StatusUnprocessableEntity, "scan request: artifact repository and digest are required")
		return
	}
	if _, _, status, msg := parseCapabilities(req, s.opts.SBOMEnabled); status != 0 {
		s.writeError(w, status, msg)
		return
	}
	j, err := s.store.Create(req)
	if err != nil {
		s.writeError(w, http.StatusInternalServerError, "create job: "+err.Error())
		return
	}
	go s.runScan(j)
	writeJSON(w, http.StatusAccepted, harbor.MimeTypeScanResponse, harbor.ScanResponse{ID: j.ID})
}

// runScan drives one job to Finished or Failed. It runs in its own
// goroutine; panics are recovered and stored as job errors.
func (s *Server) runScan(j *job.Job) {
	defer func() {
		if p := recover(); p != nil {
			_ = s.store.SetError(j.ID, fmt.Sprintf("scan panicked: %v", p))
		}
	}()
	// Wait for a scan slot while still Pending, so Harbor keeps polling.
	if s.opts.Gate != nil {
		ctx, cancel := context.Background(), context.CancelFunc(func() {})
		if s.opts.QueueTimeout > 0 {
			ctx, cancel = context.WithTimeout(ctx, s.opts.QueueTimeout)
		}
		release, err := s.opts.Gate.AcquireScan(ctx)
		cancel()
		if err != nil {
			_ = s.store.SetError(j.ID, "no scan slot within the queue timeout: "+err.Error())
			return
		}
		defer release()
	}
	if err := s.store.SetRunning(j.ID); err != nil {
		return // the job was cleaned up before the scan started
	}
	log := s.opts.Logger.With("job", j.ID, "repository", j.Request.Artifact.Repository, "digest", j.Request.Artifact.Digest)
	log.Info("scan started")
	start := time.Now()
	// One deadline for every step, so a job asking for a scan and SBOMs
	// cannot hold its slot for a multiple of the scan timeout.
	ctx, cancel := context.Background(), context.CancelFunc(func() {})
	if s.opts.JobTimeout > 0 {
		ctx, cancel = context.WithTimeout(ctx, s.opts.JobTimeout)
	}
	defer cancel()
	fail := func(what string, err error) {
		log.Error(what+" failed", "error", err.Error(), "duration", time.Since(start).String())
		_ = s.store.SetError(j.ID, err.Error())
	}
	wantVuln, sbomTypes, _, _ := parseCapabilities(j.Request, s.opts.SBOMEnabled)
	var report *harbor.ScanReport
	if wantVuln {
		doc, err := s.runner.Scan(ctx, j.Request)
		if err != nil {
			fail("scan", err)
			return
		}
		mapper := &grype.Mapper{Options: s.opts.MapperOptions, Scanner: s.opts.Scanner, Now: time.Now}
		report = mapper.Map(doc, j.Request.Artifact)
		log.Info("scan finished", "severity", string(report.Severity), "findings", len(report.Vulnerabilities),
			"matches", len(doc.Matches), "duration", time.Since(start).String())
	}
	var sboms map[string]*harbor.SBOMReport
	if len(sbomTypes) > 0 {
		// One Syft catalog produces every requested format.
		docs, err := s.runner.SBOM(ctx, j.Request, sbomTypes)
		if err != nil {
			fail("sbom", err)
			return
		}
		sboms = map[string]*harbor.SBOMReport{}
		for _, mt := range sbomTypes {
			data := docs[mt]
			sboms[mt] = &harbor.SBOMReport{
				GeneratedAt: time.Now(),
				Artifact:    j.Request.Artifact,
				Scanner:     s.opts.Scanner,
				MediaType:   mt,
				SBOM:        data,
			}
			log.Info("sbom finished", "media_type", mt, "bytes", len(data), "duration", time.Since(start).String())
		}
	}
	_ = s.store.SetResult(j.ID, report, sboms)
}

// parseCapabilities derives what a scan request asks for. Without
// enabled_capabilities (Harbor before 2.11) it is a vulnerability scan. A
// non-zero status means the request is rejected with that code and message:
// 400 for an unknown type or a missing/unsupported SBOM media type, 501 when
// SBOM generation is disabled.
func parseCapabilities(req harbor.ScanRequest, sbomEnabled bool) (vuln bool, sbomTypes []string, status int, msg string) {
	if len(req.EnabledCapabilities) == 0 {
		return true, nil, 0, ""
	}
	for _, c := range req.EnabledCapabilities {
		switch c.Type {
		case harbor.CapabilityVulnerability:
			vuln = true
		case harbor.CapabilitySBOM:
			if !sbomEnabled {
				return false, nil, http.StatusNotImplemented, "SBOM generation is not enabled on this scanner"
			}
			if c.Parameters == nil || len(c.Parameters.SBOMMediaTypes) == 0 {
				return false, nil, http.StatusBadRequest, "missing SBOM media type (parameters.sbom_media_types)"
			}
			for _, mt := range c.Parameters.SBOMMediaTypes {
				if !isSBOMMediaType(mt) {
					return false, nil, http.StatusBadRequest, fmt.Sprintf("unsupported SBOM media type %q", mt)
				}
				if !slices.Contains(sbomTypes, mt) {
					sbomTypes = append(sbomTypes, mt)
				}
			}
		default:
			return false, nil, http.StatusBadRequest, fmt.Sprintf("unsupported capability type %q", c.Type)
		}
	}
	return vuln, sbomTypes, 0, ""
}

func isSBOMMediaType(mt string) bool {
	return mt == harbor.MediaTypeSPDX || mt == harbor.MediaTypeCycloneDX
}

func (s *Server) handleReport(w http.ResponseWriter, r *http.Request) {
	j, err := s.store.Get(r.PathValue("id"))
	if err != nil {
		if errors.Is(err, job.ErrNotFound) {
			s.writeError(w, http.StatusNotFound, "scan job not found")
			return
		}
		s.writeError(w, http.StatusInternalServerError, "read job: "+err.Error())
		return
	}
	switch j.Status {
	case job.StatusPending, job.StatusRunning:
		w.Header().Set("Location", r.URL.RequestURI()) // keeps ?sbom_media_type=
		w.Header().Set("Refresh-After", strconv.Itoa(s.opts.RefreshAfter))
		w.WriteHeader(http.StatusFound)
		return
	case job.StatusFailed:
		msg := j.Error
		if msg == "" {
			msg = "scan failed"
		}
		s.writeError(w, http.StatusInternalServerError, msg)
		return
	}
	mime, ok := negotiateReportMime(r.Header.Get("Accept"))
	if !ok {
		s.writeError(w, http.StatusBadRequest, "unsupported Accept header: "+r.Header.Get("Accept"))
		return
	}
	if mime == harbor.MimeTypeSBOMReport {
		mt := r.URL.Query().Get("sbom_media_type")
		if mt == "" {
			s.writeError(w, http.StatusBadRequest, "missing sbom_media_type query parameter")
			return
		}
		if !isSBOMMediaType(mt) {
			s.writeError(w, http.StatusBadRequest, fmt.Sprintf("unsupported sbom_media_type %q", mt))
			return
		}
		rep, ok := j.SBOMs[mt]
		if !ok {
			s.writeError(w, http.StatusBadRequest, fmt.Sprintf("no %s SBOM was requested for this scan", mt))
			return
		}
		writeJSON(w, http.StatusOK, mime, rep)
		return
	}
	if j.Report == nil {
		s.writeError(w, http.StatusBadRequest, "no vulnerability report was requested for this scan")
		return
	}
	writeJSON(w, http.StatusOK, mime, j.Report)
}

// negotiateReportMime picks the report MIME type for an Accept header:
// "" and "*/*" default to the v1.1 security report; among several
// comma-separated values the first supported one wins.
func negotiateReportMime(accept string) (string, bool) {
	if accept == "" || accept == "*/*" {
		return harbor.MimeTypeSecurityVulnReport, true
	}
	for _, part := range strings.Split(accept, ",") {
		part = strings.TrimSpace(part)
		switch part { // the canonical constants include their "; version=..." parameter
		case harbor.MimeTypeSecurityVulnReport:
			return harbor.MimeTypeSecurityVulnReport, true
		case harbor.MimeTypeLegacyVulnReport:
			return harbor.MimeTypeLegacyVulnReport, true
		case harbor.MimeTypeSBOMReport:
			return harbor.MimeTypeSBOMReport, true
		}
		if i := strings.IndexByte(part, ';'); i >= 0 { // also match on the base type
			part = strings.TrimSpace(part[:i])
		}
		if part == "application/vnd.security.sbom.report+json" {
			return harbor.MimeTypeSBOMReport, true
		}
		if part == "*/*" {
			return harbor.MimeTypeSecurityVulnReport, true
		}
	}
	return "", false
}

// writeError answers with a MimeTypeError envelope.
func (s *Server) writeError(w http.ResponseWriter, code int, message string) {
	writeJSON(w, code, harbor.MimeTypeError, harbor.ErrorResponse{Error: harbor.Error{Message: message}})
}

func writeJSON(w http.ResponseWriter, code int, contentType string, payload any) {
	data, err := json.Marshal(payload)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", contentType)
	w.WriteHeader(code)
	_, _ = w.Write(data)
	_, _ = w.Write([]byte{'\n'})
}
