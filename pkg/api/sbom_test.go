package api

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/TechPrototyper/harbor-scanner-grype/pkg/grype"
	"github.com/TechPrototyper/harbor-scanner-grype/pkg/harbor"
	"github.com/TechPrototyper/harbor-scanner-grype/pkg/job"
)

var errTest = errors.New("syft exploded")

func sbomServer(fr *fakeRunner, enabled bool) *Server {
	return New(Options{
		Scanner:     harbor.Scanner{Name: "Grype", Vendor: "Anchore", Version: "0.122.1"},
		SBOMEnabled: enabled,
	}, job.NewMemoryStore(), fr)
}

func capBody(caps ...harbor.RequestedCapability) []byte {
	b, _ := json.Marshal(harbor.ScanRequest{
		Registry:            harbor.Registry{URL: "https://harbor.example", Authorization: "Basic abc"},
		Artifact:            harbor.Artifact{Repository: "lib/app", Digest: "sha256:0000", MimeType: harbor.MimeTypeOCIArtifact},
		EnabledCapabilities: caps,
	})
	return b
}

func sbomCap(types ...string) harbor.RequestedCapability {
	return harbor.RequestedCapability{Type: "sbom", ProducesMimeTypes: []string{harbor.MimeTypeSBOMReport},
		Parameters: &harbor.CapabilityParams{SBOMMediaTypes: types}}
}

func postCaps(t *testing.T, s *Server, caps ...harbor.RequestedCapability) string {
	t.Helper()
	rr := do(s, http.MethodPost, BasePath+"/scan", capBody(caps...), "")
	if rr.Code != http.StatusAccepted {
		t.Fatalf("POST /scan = %d %s", rr.Code, rr.Body.String())
	}
	var resp harbor.ScanResponse
	_ = json.Unmarshal(rr.Body.Bytes(), &resp)
	return resp.ID
}

func getReport(t *testing.T, s *Server, id, accept, query string) *httptest.ResponseRecorder {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		rr := do(s, http.MethodGet, BasePath+"/scan/"+id+"/report"+query, nil, accept)
		if rr.Code != http.StatusFound {
			return rr
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("scan never finished")
	return nil
}

func TestMetadataAdvertisesSBOM(t *testing.T) {
	md := sbomServer(&fakeRunner{}, true).Metadata()
	if len(md.Capabilities) != 2 {
		t.Fatalf("want 2 capabilities, got %+v", md.Capabilities)
	}
	if v := md.Capabilities[0]; v.Type != "vulnerability" || v.AdditionalAttributes != nil {
		t.Errorf("vulnerability capability = %+v", v)
	}
	c := md.Capabilities[1]
	if c.Type != "sbom" {
		t.Fatalf("type = %q", c.Type)
	}
	if strings.Join(c.ProducesMimeTypes, ",") != harbor.MimeTypeSBOMReport {
		t.Errorf("produces = %v", c.ProducesMimeTypes)
	}
	if strings.Join(c.ConsumesMimeTypes, ",") != harbor.MimeTypeOCIArtifact+","+harbor.MimeTypeDockerArtifact {
		t.Errorf("consumes = %v", c.ConsumesMimeTypes)
	}
	if c.AdditionalAttributes == nil || strings.Join(c.AdditionalAttributes.SBOMMediaTypes, ",") != "application/spdx+json,application/vnd.cyclonedx+json" {
		t.Errorf("additional_attributes = %+v", c.AdditionalAttributes)
	}
	raw, _ := json.Marshal(md)
	if !strings.Contains(string(raw), `"additional_attributes":{"sbom_media_types"`) {
		t.Errorf("wire form = %s", raw)
	}
}

func TestMetadataOmitsSBOMWhenDisabled(t *testing.T) {
	md := sbomServer(&fakeRunner{}, false).Metadata()
	if len(md.Capabilities) != 1 || md.Capabilities[0].Type != "vulnerability" {
		t.Fatalf("capabilities = %+v", md.Capabilities)
	}
}

func TestParseCapabilities(t *testing.T) {
	vuln := harbor.RequestedCapability{Type: "vulnerability"}
	cases := []struct {
		name      string
		caps      []harbor.RequestedCapability
		enabled   bool
		wantVuln  bool
		wantTypes string
		wantCode  int
	}{
		{"none means vulnerability", nil, true, true, "", 0},
		{"vuln only", []harbor.RequestedCapability{vuln}, true, true, "", 0},
		{"sbom only", []harbor.RequestedCapability{sbomCap(harbor.MediaTypeSPDX)}, true, false, harbor.MediaTypeSPDX, 0},
		{"both", []harbor.RequestedCapability{vuln, sbomCap(harbor.MediaTypeSPDX, harbor.MediaTypeCycloneDX, harbor.MediaTypeSPDX)}, true, true,
			harbor.MediaTypeSPDX + "," + harbor.MediaTypeCycloneDX, 0},
		{"sbom disabled", []harbor.RequestedCapability{sbomCap(harbor.MediaTypeSPDX)}, false, false, "", 501},
		{"no media type", []harbor.RequestedCapability{{Type: "sbom"}}, true, false, "", 400},
		{"bad media type", []harbor.RequestedCapability{sbomCap("text/plain")}, true, false, "", 400},
		{"unknown type", []harbor.RequestedCapability{{Type: "malware"}}, true, false, "", 400},
	}
	for _, c := range cases {
		v, types, code, _ := parseCapabilities(harbor.ScanRequest{EnabledCapabilities: c.caps}, c.enabled)
		if code != c.wantCode || (code == 0 && (v != c.wantVuln || strings.Join(types, ",") != c.wantTypes)) {
			t.Errorf("%s: vuln=%v types=%v code=%d", c.name, v, types, code)
		}
	}
}

func TestParseScanRequestFromHarbor(t *testing.T) {
	// Shape sent by Harbor 2.15 for "Generate SBOM".
	raw := `{"registry":{"url":"http://core:8080","authorization":"Bearer x"},
	"artifact":{"repository":"library/app","tag":"1","digest":"sha256:0000","mime_type":"application/vnd.oci.image.manifest.v1+json","size":5},
	"enabled_capabilities":[{"type":"sbom","produces_mime_types":["application/vnd.security.sbom.report+json; version=1.0"],"parameters":{"sbom_media_types":["application/spdx+json"]}}]}`
	var req harbor.ScanRequest
	if err := json.Unmarshal([]byte(raw), &req); err != nil {
		t.Fatal(err)
	}
	v, types, code, _ := parseCapabilities(req, true)
	if v || code != 0 || len(types) != 1 || types[0] != harbor.MediaTypeSPDX {
		t.Fatalf("vuln=%v types=%v code=%d", v, types, code)
	}
	null := `{"registry":{"url":"http://c"},"artifact":{"repository":"a","digest":"d"},"enabled_capabilities":[{"type":"vulnerability","parameters":null}]}`
	if err := json.Unmarshal([]byte(null), &req); err != nil {
		t.Fatalf("null parameters must parse: %v", err)
	}
}

func TestScanRejectsBadCapabilities(t *testing.T) {
	s := sbomServer(&fakeRunner{}, true)
	for _, c := range []struct {
		caps []harbor.RequestedCapability
		code int
	}{
		{[]harbor.RequestedCapability{{Type: "sbom"}}, 400},
		{[]harbor.RequestedCapability{sbomCap("application/xml")}, 400},
		{[]harbor.RequestedCapability{{Type: "x"}}, 400},
	} {
		if rr := do(s, http.MethodPost, BasePath+"/scan", capBody(c.caps...), ""); rr.Code != c.code {
			t.Errorf("%+v = %d %s", c.caps, rr.Code, rr.Body.String())
		}
	}
	off := sbomServer(&fakeRunner{}, false)
	if rr := do(off, http.MethodPost, BasePath+"/scan", capBody(sbomCap(harbor.MediaTypeSPDX)), ""); rr.Code != http.StatusNotImplemented {
		t.Errorf("disabled = %d", rr.Code)
	}
}

func TestSBOMReportEnvelope(t *testing.T) {
	fr := &fakeRunner{sbom: []byte(`{"spdxVersion":"SPDX-2.3","packages":[]}`)}
	s := sbomServer(fr, true)
	id := postCaps(t, s, sbomCap(harbor.MediaTypeSPDX))
	q := "?sbom_media_type=" + url.QueryEscape(harbor.MediaTypeSPDX)
	rr := getReport(t, s, id, harbor.MimeTypeSBOMReport, q)
	if rr.Code != http.StatusOK {
		t.Fatalf("report = %d %s", rr.Code, rr.Body.String())
	}
	if ct := rr.Header().Get("Content-Type"); ct != harbor.MimeTypeSBOMReport {
		t.Errorf("content-type = %q", ct)
	}
	var env map[string]json.RawMessage
	if err := json.Unmarshal(rr.Body.Bytes(), &env); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"generated_at", "artifact", "scanner", "media_type", "sbom"} {
		if _, ok := env[k]; !ok {
			t.Errorf("envelope lacks %q: %s", k, rr.Body.String())
		}
	}
	var mt string
	_ = json.Unmarshal(env["media_type"], &mt)
	if mt != harbor.MediaTypeSPDX {
		t.Errorf("media_type = %q", mt)
	}
	var sb map[string]any
	if err := json.Unmarshal(env["sbom"], &sb); err != nil || sb["spdxVersion"] != "SPDX-2.3" {
		t.Errorf("sbom = %s (%v)", env["sbom"], err)
	}
	if _, ok := env["vulnerabilities"]; ok {
		t.Error("sbom envelope must not carry vulnerabilities")
	}
	if len(fr.sbomReq) != 1 || fr.sbomReq[0] != harbor.MediaTypeSPDX {
		t.Errorf("syft calls = %v", fr.sbomReq)
	}
	// Vulnerability report of an sbom-only job, and the other format.
	if rr := getReport(t, s, id, harbor.MimeTypeSecurityVulnReport, ""); rr.Code != http.StatusBadRequest {
		t.Errorf("vuln report of sbom-only job = %d", rr.Code)
	}
	q2 := "?sbom_media_type=" + url.QueryEscape(harbor.MediaTypeCycloneDX)
	if rr := getReport(t, s, id, harbor.MimeTypeSBOMReport, q2); rr.Code != http.StatusBadRequest {
		t.Errorf("not-requested format = %d", rr.Code)
	}
}

func TestSBOMReportQueryErrors(t *testing.T) {
	s := sbomServer(&fakeRunner{sbom: []byte(`{}`)}, true)
	id := postCaps(t, s, sbomCap(harbor.MediaTypeSPDX))
	for _, q := range []string{"", "?sbom_media_type=text%2Fplain"} {
		if rr := getReport(t, s, id, harbor.MimeTypeSBOMReport, q); rr.Code != http.StatusBadRequest {
			t.Errorf("query %q = %d, want 400", q, rr.Code)
		}
	}
}

func TestBothCapabilities(t *testing.T) {
	fr := &fakeRunner{doc: &grype.Document{}, sbom: []byte(`{"bomFormat":"CycloneDX"}`)}
	s := sbomServer(fr, true)
	id := postCaps(t, s, harbor.RequestedCapability{Type: "vulnerability"}, sbomCap(harbor.MediaTypeSPDX, harbor.MediaTypeCycloneDX))
	if rr := getReport(t, s, id, harbor.MimeTypeSecurityVulnReport, ""); rr.Code != http.StatusOK {
		t.Fatalf("vuln = %d %s", rr.Code, rr.Body.String())
	}
	for _, mt := range []string{harbor.MediaTypeSPDX, harbor.MediaTypeCycloneDX} {
		rr := getReport(t, s, id, harbor.MimeTypeSBOMReport, "?sbom_media_type="+url.QueryEscape(mt))
		if rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), `"media_type":"`+mt+`"`) {
			t.Errorf("%s = %d %s", mt, rr.Code, rr.Body.String())
		}
	}
}

func TestSBOMFailureFailsJob(t *testing.T) {
	s := sbomServer(&fakeRunner{sbomErr: errTest}, true)
	id := postCaps(t, s, sbomCap(harbor.MediaTypeSPDX))
	rr := getReport(t, s, id, harbor.MimeTypeSBOMReport, "?sbom_media_type="+url.QueryEscape(harbor.MediaTypeSPDX))
	if rr.Code != http.StatusInternalServerError || !strings.Contains(rr.Body.String(), "syft exploded") {
		t.Fatalf("= %d %s", rr.Code, rr.Body.String())
	}
}

func TestLegacyRequestStaysVulnerabilityOnly(t *testing.T) {
	fr := &fakeRunner{doc: &grype.Document{}}
	s := sbomServer(fr, true)
	id := postScan(t, s)
	if rr := waitFinished(t, s, id); rr.Code != http.StatusOK {
		t.Fatalf("report = %d", rr.Code)
	}
	if len(fr.sbomReq) != 0 {
		t.Errorf("syft must not run: %v", fr.sbomReq)
	}
}

func TestNegotiateSBOM(t *testing.T) {
	for _, a := range []string{harbor.MimeTypeSBOMReport, "application/vnd.security.sbom.report+json"} {
		if m, ok := negotiateReportMime(a); !ok || m != harbor.MimeTypeSBOMReport {
			t.Errorf("%q -> %q %v", a, m, ok)
		}
	}
}

func TestJobStepsShareOneDeadline(t *testing.T) {
	fr := &fakeRunner{doc: &grype.Document{}, sbom: []byte(`{}`)}
	s := New(Options{Scanner: harbor.Scanner{Name: "Grype"}, SBOMEnabled: true, JobTimeout: time.Minute}, job.NewMemoryStore(), fr)
	id := postCaps(t, s, harbor.RequestedCapability{Type: "vulnerability"}, sbomCap(harbor.MediaTypeSPDX, harbor.MediaTypeCycloneDX))
	if rr := getReport(t, s, id, harbor.MimeTypeSecurityVulnReport, ""); rr.Code != http.StatusOK {
		t.Fatalf("vuln = %d %s", rr.Code, rr.Body.String())
	}
	fr.mu.Lock()
	defer fr.mu.Unlock()
	if len(fr.ends) != 2 || fr.ends[0].IsZero() {
		t.Fatalf("deadlines = %v, want scan and one SBOM run", fr.ends)
	}
	if fr.sbomRuns != 1 || len(fr.sbomReq) != 2 {
		t.Fatalf("both formats must come from one catalog: runs=%d types=%v", fr.sbomRuns, fr.sbomReq)
	}
	for _, d := range fr.ends[1:] {
		if !d.Equal(fr.ends[0]) {
			t.Fatalf("every step must share the job deadline: %v", fr.ends)
		}
	}
}

func TestPendingSBOMLocationKeepsQuery(t *testing.T) {
	fr := &fakeRunner{doc: &grype.Document{}, sbom: []byte(`{}`), release: make(chan struct{})}
	defer close(fr.release)
	s := sbomServer(fr, true)
	id := postCaps(t, s, harbor.RequestedCapability{Type: "vulnerability"}, sbomCap(harbor.MediaTypeSPDX))
	q := "?sbom_media_type=" + url.QueryEscape(harbor.MediaTypeSPDX)
	rr := do(s, http.MethodGet, BasePath+"/scan/"+id+"/report"+q, nil, harbor.MimeTypeSBOMReport)
	if rr.Code != http.StatusFound {
		t.Fatalf("pending = %d, want 302", rr.Code)
	}
	if loc := rr.Header().Get("Location"); loc != BasePath+"/scan/"+id+"/report"+q {
		t.Fatalf("Location = %q, must keep the query", loc)
	}
}
