package grype

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/TechPrototyper/harbor-scanner-grype/pkg/harbor"
)

func loadFixture(t *testing.T) *Document {
	t.Helper()
	raw, err := os.ReadFile("testdata/grype-sample.json")
	if err != nil {
		t.Fatal(err)
	}
	var doc Document
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("fixture must parse: %v", err)
	}
	if len(doc.Matches) != 4 {
		t.Fatalf("fixture sanity: want 4 matches, got %d", len(doc.Matches))
	}
	return &doc
}

var testArtifact = harbor.Artifact{Repository: "lib/app", Digest: "sha256:0000", Tag: "1.0", MimeType: harbor.MimeTypeOCIArtifact}

func newTestMapper() *Mapper {
	m := NewMapper(harbor.Scanner{Name: "Grype", Vendor: "Anchore", Version: "0.112.0"})
	m.Now = func() time.Time { return time.Date(2026, 9, 7, 10, 0, 0, 0, time.UTC) }
	return m
}

func mustMap(t *testing.T, m *Mapper, doc *Document) *harbor.ScanReport {
	t.Helper()
	rep := m.Map(doc, testArtifact)
	if rep == nil {
		t.Fatal("Map returned nil")
	}
	return rep
}

func findItem(t *testing.T, rep *harbor.ScanReport, id string) harbor.VulnerabilityItem {
	t.Helper()
	for _, v := range rep.Vulnerabilities {
		if v.ID == id {
			return v
		}
	}
	t.Fatalf("item %s not in report (have %v)", id, ids(rep))
	return harbor.VulnerabilityItem{}
}

func ids(rep *harbor.ScanReport) []string {
	out := []string{}
	for _, v := range rep.Vulnerabilities {
		out = append(out, v.ID)
	}
	return out
}

func TestMapSeverity(t *testing.T) {
	cases := map[string]harbor.Severity{
		"Critical": harbor.SevCritical, "critical": harbor.SevCritical,
		"High": harbor.SevHigh, "Medium": harbor.SevMedium, "Low": harbor.SevLow,
		"Negligible": harbor.SevNegligible, "Unknown": harbor.SevUnknown,
		"": harbor.SevUnknown, "bogus": harbor.SevUnknown,
	}
	for in, want := range cases {
		if got := MapSeverity(in); got != want {
			t.Errorf("MapSeverity(%q) = %s, want %s", in, got, want)
		}
	}
}

func TestMapEnvelope(t *testing.T) {
	rep := mustMap(t, newTestMapper(), loadFixture(t))
	if rep.Artifact != testArtifact {
		t.Errorf("artifact must be echoed, got %+v", rep.Artifact)
	}
	if rep.Scanner.Name != "Grype" || rep.Scanner.Version != "0.112.0" {
		t.Errorf("scanner info wrong: %+v", rep.Scanner)
	}
	if !rep.GeneratedAt.Equal(time.Date(2026, 9, 7, 10, 0, 0, 0, time.UTC)) {
		t.Errorf("generated_at must come from Now(), got %v", rep.GeneratedAt)
	}
	if rep.Severity != harbor.SevCritical {
		t.Errorf("report severity must be the max (Critical), got %s", rep.Severity)
	}
}

func TestMapDeduplicatesAndCounts(t *testing.T) {
	rep := mustMap(t, newTestMapper(), loadFixture(t))
	if len(rep.Vulnerabilities) != 3 {
		t.Fatalf("want 3 items (duplicate zlib merged), got %d: %v", len(rep.Vulnerabilities), ids(rep))
	}
	z := findItem(t, rep, "CVE-2023-45853")
	// links: dataSource first, then urls, deduplicated across both matches
	wantLinks := []string{
		"https://nvd.nist.gov/vuln/detail/CVE-2023-45853",
		"https://github.com/madler/zlib/pull/843",
	}
	if len(z.Links) != len(wantLinks) {
		t.Fatalf("zlib links = %v, want %v", z.Links, wantLinks)
	}
	for i := range wantLinks {
		if z.Links[i] != wantLinks[i] {
			t.Fatalf("zlib links = %v, want %v", z.Links, wantLinks)
		}
	}
	if z.Layer == nil || z.Layer.Digest != "sha256:aaaa1111aaaa1111aaaa1111aaaa1111aaaa1111aaaa1111aaaa1111aaaa1111" {
		t.Errorf("first match's layer must win, got %+v", z.Layer)
	}
}

func TestMapFieldsCritical(t *testing.T) {
	rep := mustMap(t, newTestMapper(), loadFixture(t))
	z := findItem(t, rep, "CVE-2023-45853")
	if z.Pkg != "zlib" || z.Version != "1.2.13-r1" {
		t.Errorf("package/version wrong: %s %s", z.Pkg, z.Version)
	}
	if z.FixVersion != "1.3.1" {
		t.Errorf("fix_version = %q, want 1.3.1", z.FixVersion)
	}
	if z.Severity != harbor.SevCritical {
		t.Errorf("severity = %s", z.Severity)
	}
	if z.Description == "" {
		t.Errorf("description must be copied")
	}
	if z.PreferredCVSS == nil || z.PreferredCVSS.ScoreV3 == nil || *z.PreferredCVSS.ScoreV3 != 9.8 {
		t.Fatalf("preferred_cvss.score_v3 = %+v, want 9.8", z.PreferredCVSS)
	}
	if z.PreferredCVSS.VectorV3 != "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" {
		t.Errorf("vector_v3 = %q", z.PreferredCVSS.VectorV3)
	}
	if z.PreferredCVSS.ScoreV2 == nil || *z.PreferredCVSS.ScoreV2 != 7.5 || z.PreferredCVSS.VectorV2 != "AV:N/AC:L/Au:N/C:P/I:P/A:P" {
		t.Errorf("cvss v2 = %+v", z.PreferredCVSS)
	}
	if len(z.CweIDs) != 1 || z.CweIDs[0] != "CWE-190" {
		t.Errorf("cwe_ids = %v", z.CweIDs)
	}
	if z.VendorAttributes[AttrPURL] != "pkg:apk/alpine/zlib@1.2.13-r1?arch=x86_64&distro=alpine-3.18" {
		t.Errorf("vendor purl = %v", z.VendorAttributes[AttrPURL])
	}
	if z.VendorAttributes[AttrNamespace] != "nvd:cpe" || z.VendorAttributes[AttrMatcher] != "apk-matcher" {
		t.Errorf("vendor attrs = %v", z.VendorAttributes)
	}
	if z.VendorAttributes[AttrFixState] != "fixed" {
		t.Errorf("fix_state = %v", z.VendorAttributes[AttrFixState])
	}
}

func TestMapPrefersCVEOverGHSA(t *testing.T) {
	rep := mustMap(t, newTestMapper(), loadFixture(t))
	g := findItem(t, rep, "CVE-2024-24790")
	if g.Pkg != "stdlib" || g.Version != "go1.21.5" {
		t.Errorf("package wrong: %+v", g)
	}
	if g.VendorAttributes[AttrGrypeID] != "GHSA-8jgm-h7xq-8rr6" {
		t.Errorf("original GHSA id must be kept in vendor_attributes, got %v", g.VendorAttributes)
	}
	// severity stays the one Grype assigned to the match, not the related CVE's
	if g.Severity != harbor.SevHigh {
		t.Errorf("severity = %s, want High", g.Severity)
	}
	if g.FixVersion != "" {
		t.Errorf("not-fixed must give empty fix_version, got %q", g.FixVersion)
	}
	// links carry both the GHSA and the CVE sources
	has := func(s string) bool {
		for _, l := range g.Links {
			if l == s {
				return true
			}
		}
		return false
	}
	if !has("https://github.com/advisories/GHSA-8jgm-h7xq-8rr6") || !has("https://nvd.nist.gov/vuln/detail/CVE-2024-24790") {
		t.Errorf("links = %v", g.Links)
	}
	if p := g.PreferredCVSS; p == nil || p.ScoreV3 == nil || *p.ScoreV3 != 9.8 || p.VectorV3 != "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" {
		t.Errorf("the GHSA has no score of its own, so preferred_cvss must be the related CVE's 9.8, got %+v", g.PreferredCVSS)
	}
	if m, _ := g.VendorAttributes[AttrCVSS].(map[string]map[string]any); len(m) != 1 || m["nvd"]["V3Score"] != 9.8 {
		t.Errorf("CVSS = %v, want only nvd 9.8", g.VendorAttributes[AttrCVSS])
	}
}

func TestMapPreferCVEDisabled(t *testing.T) {
	m := newTestMapper()
	m.Options.PreferCVE = false
	rep := mustMap(t, m, loadFixture(t))
	g := findItem(t, rep, "GHSA-8jgm-h7xq-8rr6")
	if _, ok := g.VendorAttributes[AttrGrypeID]; ok {
		t.Errorf("grype_id must not be set when the id is unchanged")
	}
}

func TestMapNegligibleAndEmpty(t *testing.T) {
	rep := mustMap(t, newTestMapper(), loadFixture(t))
	n := findItem(t, rep, "CVE-2022-1234")
	if n.Severity != harbor.SevNegligible {
		t.Errorf("severity = %s, want Negligible", n.Severity)
	}
	if n.Links == nil || len(n.Links) != 1 || n.Links[0] != "https://security-tracker.debian.org/tracker/CVE-2022-1234" {
		t.Errorf("links must be non-nil and contain dataSource, got %v", n.Links)
	}
	if n.PreferredCVSS != nil || len(n.CweIDs) != 0 {
		t.Errorf("no cvss/cwe expected: %+v %v", n.PreferredCVSS, n.CweIDs)
	}
}

func TestMapOrdering(t *testing.T) {
	rep := mustMap(t, newTestMapper(), loadFixture(t))
	want := []string{"CVE-2023-45853", "CVE-2024-24790", "CVE-2022-1234"}
	got := ids(rep)
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("order = %v, want %v (severity desc, id asc)", got, want)
		}
	}
}

func TestMapEmptyDocument(t *testing.T) {
	rep := newTestMapper().Map(&Document{}, testArtifact)
	if rep == nil || rep.Vulnerabilities == nil || len(rep.Vulnerabilities) != 0 {
		t.Fatalf("empty doc must give empty non-nil slice, got %+v", rep)
	}
	if rep.Severity != harbor.SevUnknown {
		t.Errorf("empty report severity = %s, want Unknown", rep.Severity)
	}
	raw, _ := json.Marshal(rep)
	if string(raw) == "" || !json.Valid(raw) {
		t.Fatal("report must marshal")
	}
}

// Regression (review after WP2): the first CVSS 3.x and the first CVSS
// 2.x entry must win, and a v2-only entry must never land in the v3 slot.
func TestPreferredCVSSFirstOfEachVersion(t *testing.T) {
	doc := &Document{Matches: []Match{{
		Vulnerability: Vulnerability{VulnerabilityMetadata: VulnerabilityMetadata{
			ID: "CVE-2020-0001", Severity: "High",
			Cvss: []Cvss{
				{Version: "2.0", Vector: "v2-first", Metrics: CvssMetrics{BaseScore: 5.0}},
				{Version: "3.1", Vector: "v3-first", Metrics: CvssMetrics{BaseScore: 8.1}},
				{Version: "3.0", Vector: "v3-second", Metrics: CvssMetrics{BaseScore: 9.9}},
				{Version: "2.0", Vector: "v2-second", Metrics: CvssMetrics{BaseScore: 6.0}},
			},
		}},
		Artifact: Package{Name: "p", Version: "1"},
	}, {
		Vulnerability: Vulnerability{VulnerabilityMetadata: VulnerabilityMetadata{
			ID: "CVE-2020-0002", Severity: "Low",
			Cvss: []Cvss{{Version: "2.0", Vector: "only-v2", Metrics: CvssMetrics{BaseScore: 4.4}}},
		}},
		Artifact: Package{Name: "q", Version: "1"},
	}}}
	rep := mustMap(t, newTestMapper(), doc)
	a := findItem(t, rep, "CVE-2020-0001")
	if a.PreferredCVSS == nil || a.PreferredCVSS.VectorV3 != "v3-first" || *a.PreferredCVSS.ScoreV3 != 8.1 {
		t.Errorf("first v3 must win: %+v", a.PreferredCVSS)
	}
	if a.PreferredCVSS.VectorV2 != "v2-first" || *a.PreferredCVSS.ScoreV2 != 5.0 {
		t.Errorf("first v2 must win: %+v", a.PreferredCVSS)
	}
	b := findItem(t, rep, "CVE-2020-0002")
	if b.PreferredCVSS == nil || b.PreferredCVSS.ScoreV3 != nil || b.PreferredCVSS.VectorV2 != "only-v2" {
		t.Errorf("v2-only entry must fill the v2 slot only: %+v", b.PreferredCVSS)
	}
}

func TestMapPicksFixForInstalledBranch(t *testing.T) {
	doc := &Document{Matches: []Match{{
		Vulnerability: Vulnerability{
			VulnerabilityMetadata: VulnerabilityMetadata{ID: "CVE-2026-0001", Severity: "High"},
			Fix:                   Fix{Versions: []string{"17.0.21.1", "21.0.13.1", "25.0.5.1", "27.0.1.1"}, State: "fixed"},
		},
		MatchDetails: []MatchDetails{{Fix: &FixDetails{SuggestedVersion: "21.0.13.1"}}},
		Artifact:     Package{Name: "openjdk", Version: "21.0.13+9-LTS"},
	}}}
	rep := mustMap(t, newTestMapper(), doc)
	if got := findItem(t, rep, "CVE-2026-0001").FixVersion; got != "21.0.13.1" {
		t.Errorf("fix_version = %q, want 21.0.13.1", got)
	}
}

func TestMapCVSSVendorAttribute(t *testing.T) {
	doc := &Document{Matches: []Match{{
		Vulnerability: Vulnerability{VulnerabilityMetadata: VulnerabilityMetadata{
			ID: "CVE-2026-0002", Severity: "High",
			Cvss: []Cvss{
				{Source: "secalert_us@oracle.com", Version: "3.1", Vector: "CVSS:3.1/AV:N", Metrics: CvssMetrics{BaseScore: 8.1}},
				{Source: "nvd@nist.gov", Type: "Primary", Version: "3.1", Vector: "CVSS:3.1/AV:L", Metrics: CvssMetrics{BaseScore: 7.0}},
				{Source: "nvd@nist.gov", Type: "Primary", Version: "2.0", Vector: "AV:N/AC:L", Metrics: CvssMetrics{BaseScore: 5.0}},
				{Version: "3.0", Vector: "CVSS:3.0/AV:A", Metrics: CvssMetrics{BaseScore: 6.1}},
				{Source: "v2only@example.org", Version: "2.0", Vector: "AV:L", Metrics: CvssMetrics{BaseScore: 2.1}},
			},
			Namespace: "github:language:java",
		}},
		Artifact: Package{Name: "p", Version: "1"},
	}, {
		Vulnerability: Vulnerability{VulnerabilityMetadata: VulnerabilityMetadata{ID: "CVE-2026-0003", Severity: "Low"}},
		Artifact:      Package{Name: "q", Version: "1"},
	}}}
	rep := mustMap(t, newTestMapper(), doc)
	got, ok := findItem(t, rep, "CVE-2026-0002").VendorAttributes[AttrCVSS].(map[string]map[string]any)
	if !ok {
		t.Fatalf("vendor_attributes[CVSS] missing or wrong type")
	}
	if len(got) != 3 {
		t.Fatalf("want sources nvd, oracle and ghsa (no v2-only source), got %v", got)
	}
	if gh := got["ghsa"]; gh["V3Score"] != 6.1 {
		t.Errorf("a source-less score from a github record must be keyed ghsa, not nvd: %v", got)
	}
	oracle := got["oracle"]
	if oracle["V3Score"] != 8.1 || oracle["V3Vector"] != "CVSS:3.1/AV:N" || oracle["V2Score"] != nil {
		t.Errorf("oracle = %v", oracle)
	}
	nvd := got["nvd"]
	if nvd["V3Score"] != 7.0 || nvd["V2Score"] != 5.0 || nvd["V2Vector"] != "AV:N/AC:L" {
		t.Errorf("nvd must keep its first v3 and v2: %v", nvd)
	}
	// Harbor's portal reads {source: {V3Score}} via JSON.
	raw, _ := json.Marshal(findItem(t, rep, "CVE-2026-0002").VendorAttributes)
	var back struct {
		CVSS map[string]map[string]any `json:"CVSS"`
	}
	if err := json.Unmarshal(raw, &back); err != nil || back.CVSS["nvd"]["V3Score"] != 7.0 {
		t.Errorf("json round trip: %v %s", err, raw)
	}
	if _, has := findItem(t, rep, "CVE-2026-0003").VendorAttributes[AttrCVSS]; has {
		t.Error("no CVSS data must not produce the attribute")
	}
}

func TestMapDropsEmptyCWEIDs(t *testing.T) {
	doc := &Document{Matches: []Match{{
		Vulnerability: Vulnerability{VulnerabilityMetadata: VulnerabilityMetadata{
			ID: "CVE-2026-0004", Severity: "Low",
			CWEs: []CWE{{ID: ""}, {ID: "CWE-79"}, {ID: ""}},
		}},
		Artifact: Package{Name: "p", Version: "1"},
	}, {
		Vulnerability: Vulnerability{VulnerabilityMetadata: VulnerabilityMetadata{
			ID: "CVE-2026-0005", Severity: "Low", CWEs: []CWE{{ID: ""}},
		}},
		Artifact: Package{Name: "q", Version: "1"},
	}}}
	rep := mustMap(t, newTestMapper(), doc)
	if got := findItem(t, rep, "CVE-2026-0004").CweIDs; len(got) != 1 || got[0] != "CWE-79" {
		t.Errorf("cwe_ids = %q", got)
	}
	if got := findItem(t, rep, "CVE-2026-0005").CweIDs; len(got) != 0 {
		t.Errorf("cwe_ids = %q, want empty", got)
	}
}

func TestMapFallsBackToRelatedCVSS(t *testing.T) {
	raw, err := os.ReadFile("testdata/grype-related-cvss.json") // excerpt of a real Ubuntu scan
	if err != nil {
		t.Fatal(err)
	}
	var doc Document
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Matches[0].Vulnerability.Cvss) != 0 {
		t.Fatal("fixture must have an empty own cvss list")
	}
	item := mustMap(t, newTestMapper(), &doc).Vulnerabilities[0]
	if item.PreferredCVSS == nil || item.PreferredCVSS.ScoreV3 == nil || *item.PreferredCVSS.ScoreV3 != 7.5 {
		t.Fatalf("preferred_cvss = %+v, want v3 7.5", item.PreferredCVSS)
	}
	m, _ := item.VendorAttributes[AttrCVSS].(map[string]map[string]any)
	if len(m) != 1 || m["redhat"]["V3Score"] != 7.5 {
		t.Fatalf("vendor_attributes CVSS = %v, want only redhat with V3Score 7.5", m)
	}
}

func TestFixStatus(t *testing.T) {
	cases := []struct{ state, fix, want string }{
		{"fixed", "1.2.3", "fixed in 1.2.3"},
		{"fixed", "", "unknown"},
		{"not-fixed", "", "not fixed"},
		{"wont-fix", "", "won't fix"},
		{"unknown", "", "unknown"},
		{"", "", "unknown"},
	}
	for _, c := range cases {
		if got := fixStatus(c.state, c.fix); got != c.want {
			t.Errorf("fixStatus(%q,%q) = %q, want %q", c.state, c.fix, got, c.want)
		}
	}
}

func TestStatusFromFixGate(t *testing.T) {
	doc := loadFixture(t)
	on := mustMap(t, newTestMapper(), doc)
	changed := false
	for _, it := range on.Vulnerabilities {
		if it.Status == "" {
			t.Errorf("%s: empty status with StatusFromFix on", it.ID)
		}
		if (it.FixVersion != "") != (it.Status == "fixed in "+it.FixVersion) {
			t.Errorf("%s: status %q does not follow fix version %q", it.ID, it.Status, it.FixVersion)
		}
		changed = true
	}
	if !changed {
		t.Fatal("no items")
	}
	m := newTestMapper()
	m.Options.StatusFromFix = false
	for _, it := range mustMap(t, m, doc).Vulnerabilities {
		if it.Status != "" {
			t.Errorf("%s: status %q with StatusFromFix off", it.ID, it.Status)
		}
	}
}

func loadDistroFixture(t *testing.T) *Document {
	t.Helper()
	raw, err := os.ReadFile("testdata/grype-distro.json")
	if err != nil {
		t.Fatal(err)
	}
	var doc Document
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	return &doc
}

// Cut from real Grype output: distro namespaces have an empty own description.
func TestMapDescriptionFallsBackToRelated(t *testing.T) {
	rep := mustMap(t, newTestMapper(), loadDistroFixture(t))
	for _, id := range []string{"CVE-2026-4738", "CVE-2026-121758"} {
		if d := findItem(t, rep, id).Description; d == "" {
			t.Errorf("%s: description must come from the related nvd:cpe entry", id)
		}
	}
	if d := findItem(t, rep, "CVE-2026-107364").Description; d != "" {
		t.Errorf("no description anywhere must stay empty, got %q", d)
	}
}

func TestCVSSSourceKey(t *testing.T) {
	for _, tc := range []struct{ source, namespace, want string }{
		{"NVD@nist.gov", "debian:distro:debian:12", "nvd"},
		{"secalert_us@oracle.com", "nvd:cpe", "oracle"},
		{"cna@security.example.org", "", "cna@security.example.org"},
		{"cna@security.example.net", "", "cna@security.example.net"},
		{"", "github:language:java", "ghsa"},
		{"", "redhat:distro:redhat:9", "redhat"},
		{"", "ubuntu:distro:ubuntu:24.04", "ubuntu"},
		{"", "nvd:cpe", "nvd"},
		{"", "govulndb:language:go", "grype"},
		{"", "", "grype"},
	} {
		if got := cvssSourceKey(tc.source, tc.namespace); got != tc.want {
			t.Errorf("cvssSourceKey(%q, %q) = %q, want %q", tc.source, tc.namespace, got, tc.want)
		}
	}
}

func TestTrivyCVSSKeepsDistinctSources(t *testing.T) {
	got := trivyCVSS([]Cvss{
		{Source: "412d305a-227d-44f9-a262-a31ba44f2aea", Version: "3.1", Vector: "first", Metrics: CvssMetrics{BaseScore: 5}},
		{Source: "00000000-1111-2222-3333-444444444444", Version: "3.1", Vector: "second", Metrics: CvssMetrics{BaseScore: 9}},
		{Source: "cna@security.example.org", Version: "3.1", Vector: "third", Metrics: CvssMetrics{BaseScore: 7}},
		{Source: "cna@security.example.net", Version: "3.1", Vector: "fourth", Metrics: CvssMetrics{BaseScore: 6}},
	}, "nvd:cpe")
	if len(got) != 4 || got["00000000-1111-2222-3333-444444444444"]["V3Score"] != 9.0 || got["cna@security.example.net"]["V3Score"] != 6.0 {
		t.Errorf("every source must keep its score: %v", got)
	}
}

// Harbor 2.15.4 has no CVSS v4 field; a v4-only finding gets no score and
// its v4 score must not leak into the v3 fields.
func TestMapV4OnlyHasNoScore(t *testing.T) {
	it := findItem(t, mustMap(t, newTestMapper(), loadDistroFixture(t)), "CVE-2026-4738")
	if it.PreferredCVSS != nil {
		t.Errorf("v4 must not fill v3/v2: %+v", it.PreferredCVSS)
	}
	if _, has := it.VendorAttributes[AttrCVSS]; has {
		t.Errorf("v4-only must not produce CVSS vendor attribute: %v", it.VendorAttributes[AttrCVSS])
	}
}

// Real Grype output names the CWE identifier "cwe".
func TestMapCWEIDsFromRealOutput(t *testing.T) {
	rep := mustMap(t, newTestMapper(), loadDistroFixture(t))
	for id, want := range map[string]string{"CVE-2026-4738": "CWE-119", "CVE-2026-121758": "CWE-126"} {
		if got := findItem(t, rep, id).CweIDs; len(got) != 1 || got[0] != want {
			t.Errorf("%s: cwe_ids = %q, want [%s]", id, got, want)
		}
	}
}

func TestMapDeduplicatesCWEIDs(t *testing.T) {
	got := cweIDs([]CWE{{ID: "CWE-79", Source: "nvd@nist.gov"}, {ID: "CWE-79", Source: "security@ubuntu.com"}, {ID: "CWE-20"}}, "CVE-2026-0001")
	if len(got) != 2 || got[0] != "CWE-79" || got[1] != "CWE-20" {
		t.Errorf("cwe_ids = %q", got)
	}
}

func TestSuggestedFixVersion(t *testing.T) {
	log4j := []string{"2.3.2", "2.12.4", "2.17.1"}
	for _, tc := range []struct {
		name     string
		details  []MatchDetails
		versions []string
		want     string
	}{
		{"suggestion wins over the oldest branch", []MatchDetails{{Fix: &FixDetails{SuggestedVersion: "2.17.1"}}}, log4j, "2.17.1"},
		{"first non-empty suggestion across details", []MatchDetails{{}, {Fix: &FixDetails{}}, {Fix: &FixDetails{SuggestedVersion: "2.17.1"}}, {Fix: &FixDetails{SuggestedVersion: "2.12.4"}}}, log4j, "2.17.1"},
		{"no suggestion falls back to the first entry", []MatchDetails{{}}, log4j, "2.3.2"},
		{"no details falls back to the first entry", nil, log4j, "2.3.2"},
		{"nothing fixed", []MatchDetails{{}}, nil, ""},
	} {
		if got := suggestedFixVersion(tc.details, tc.versions); got != tc.want {
			t.Errorf("%s: got %q, want %q", tc.name, got, tc.want)
		}
	}
}

// Cut from a real Grype v0.122.1 scan of eclipse-temurin:21.0.13_9-jre:
// fix.versions spans several release lines, suggestedVersion names the
// installed one.
func TestMapFixVersionFromRealGrype(t *testing.T) {
	raw, err := os.ReadFile("testdata/grype-multi-branch.json")
	if err != nil {
		t.Fatal(err)
	}
	var doc Document
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	m := newTestMapper()
	m.Options.StatusFromFix = true // the default; set so the status check does not depend on it
	rep := mustMap(t, m, &doc)
	for id, want := range map[string]string{
		"CVE-2026-114938": "21.0.13.1",
		"CVE-2026-114939": "21.0.13.1",
		"CVE-2026-97054":  "1.27.4", // GO-2026-6859, reported under its CVE
	} {
		it := findItem(t, rep, id)
		if it.FixVersion != want {
			t.Errorf("%s: fix_version = %q, want %q", id, it.FixVersion, want)
		}
		if it.Status != "fixed in "+want {
			t.Errorf("%s: status = %q, want %q", id, it.Status, "fixed in "+want)
		}
	}
}

// Duplicates merge into one item; a later match with a better fix source
// (suggestion, then fix.versions, then none) supplies fix_version, status and
// the fix attributes, everything else stays with the first match.
func TestMapMergeKeepsBestFix(t *testing.T) {
	// match builds match n (1, 2) for script-security; its namespace and
	// severity name n. id may be a GHSA that PreferCVE rewrites to the CVE.
	const cve, ghsa = "CVE-2026-57281", "GHSA-cfj9-2vgr-hpxp"
	match := func(n int, id, state, suggestion string, versions ...string) Match {
		m := Match{
			Vulnerability: Vulnerability{
				VulnerabilityMetadata: VulnerabilityMetadata{
					ID:        id,
					Severity:  map[int]string{1: "High", 2: "Medium"}[n],
					Namespace: fmt.Sprintf("ns-%d", n),
				},
				Fix: Fix{Versions: versions, State: state},
			},
			RelatedVulnerabilities: []VulnerabilityMetadata{{ID: cve}},
			MatchDetails:           []MatchDetails{{Matcher: fmt.Sprintf("matcher-%d", n)}},
			Artifact:               Package{Name: "script-security", Version: "1294.v99333c047434"},
		}
		if suggestion != "" {
			m.MatchDetails[0].Fix = &FixDetails{SuggestedVersion: suggestion}
		}
		return m
	}
	const fix = "1402.1405.vc96e74964250"
	for _, tc := range []struct {
		name    string
		matches []Match
		winner  int
		fix     string
	}{
		{"NVD without fix first, GHSA with suggestion later", []Match{match(1, cve, "", ""), match(2, ghsa, "fixed", fix, fix)}, 2, fix},
		{"suggestion first is kept", []Match{match(1, ghsa, "fixed", fix, fix), match(2, cve, "fixed", "1400", "1400")}, 1, fix},
		{"fallback first, suggestion later", []Match{match(1, cve, "fixed", "", "1300", fix), match(2, ghsa, "fixed", fix, fix)}, 2, fix},
		{"no fix anywhere keeps the first", []Match{match(1, cve, "not-fixed", ""), match(2, ghsa, "unknown", "")}, 1, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rep := mustMap(t, newTestMapper(), &Document{Matches: tc.matches})
			if len(rep.Vulnerabilities) != 1 {
				t.Fatalf("got %d items %v, want 1", len(rep.Vulnerabilities), ids(rep))
			}
			it := findItem(t, rep, cve)
			w := tc.matches[tc.winner-1]
			if it.FixVersion != tc.fix {
				t.Errorf("fix_version = %q, want %q", it.FixVersion, tc.fix)
			}
			if want := fixStatus(w.Vulnerability.Fix.State, tc.fix); it.Status != want {
				t.Errorf("status = %q, want %q", it.Status, want)
			}
			if got := it.VendorAttributes[AttrFixState]; (w.Vulnerability.Fix.State == "" && got != nil) || (w.Vulnerability.Fix.State != "" && got != w.Vulnerability.Fix.State) {
				t.Errorf("fix_state = %v, want match %d's %q", got, tc.winner, w.Vulnerability.Fix.State)
			}
			for attr, prefix := range map[string]string{AttrNamespace: "ns", AttrMatcher: "matcher"} {
				if got, want := it.VendorAttributes[attr], fmt.Sprintf("%s-%d", prefix, tc.winner); got != want {
					t.Errorf("%s = %v, want %s", attr, got, want)
				}
			}
			if _, ok := it.VendorAttributes[AttrGrypeID]; ok != (w.Vulnerability.ID != cve) {
				t.Errorf("grype_id present = %v, want %v", ok, w.Vulnerability.ID != cve)
			}
			if it.Severity != harbor.SevHigh {
				t.Errorf("severity = %v, want the first match's High", it.Severity)
			}
		})
	}
}

// An ELSA relating several CVEs, reported as its first CVE, shows only that
// CVE's score (shape of ELSA-2022-9221 in a real oraclelinux:8 scan).
func TestMapMultiCVEAdvisoryShowsOnlyItsCVE(t *testing.T) {
	nvd := func(id string, v float64) VulnerabilityMetadata {
		return VulnerabilityMetadata{ID: id, Namespace: "nvd:cpe", Cvss: []Cvss{{Source: "nvd@nist.gov", Version: "3.1", Vector: "v" + id, Metrics: CvssMetrics{BaseScore: v}}}}
	}
	doc := &Document{Matches: []Match{{
		Vulnerability: Vulnerability{VulnerabilityMetadata: VulnerabilityMetadata{
			ID: "ELSA-2022-9221", Namespace: "oracle:distro:oraclelinux:8", Severity: "High",
			CWEs: []CWE{{CVE: "CVE-2021-3580", ID: "CWE-20"}, {CVE: "CVE-2021-3580", ID: "CWE-20"}, {CVE: "CVE-2021-20232", ID: "CWE-416"}}}},
		RelatedVulnerabilities: []VulnerabilityMetadata{nvd("CVE-2021-3580", 7.5), nvd("CVE-2021-20232", 9.8)},
		Artifact:               Package{Name: "nettle", Version: "3.4.1"},
	}}}
	it := findItem(t, mustMap(t, newTestMapper(), doc), "CVE-2021-3580")
	if it.PreferredCVSS == nil || it.PreferredCVSS.ScoreV3 == nil || *it.PreferredCVSS.ScoreV3 != 7.5 {
		t.Errorf("preferred_cvss = %+v, want 7.5", it.PreferredCVSS)
	}
	m, _ := it.VendorAttributes[AttrCVSS].(map[string]map[string]any)
	if len(m) != 1 || m["nvd"]["V3Score"] != 7.5 {
		t.Errorf("CVSS = %v, want only nvd 7.5", m)
	}
	if len(it.CweIDs) != 1 || it.CweIDs[0] != "CWE-20" {
		t.Errorf("cwe_ids = %q, want only CVE-2021-3580's CWE-20", it.CweIDs)
	}
}

// An entry with a source keeps its key when an empty-source entry of the
// same record maps to that key too.
func TestTrivyCVSSSourcedEntryWins(t *testing.T) {
	got := trivyCVSS([]Cvss{
		{Version: "3.1", Metrics: CvssMetrics{BaseScore: 5}},
		{Source: "nvd@nist.gov", Version: "3.1", Metrics: CvssMetrics{BaseScore: 9.8}},
	}, "nvd:cpe")
	if len(got) != 1 || got["nvd"]["V3Score"] != 9.8 {
		t.Errorf("CVSS = %v, want nvd 9.8", got)
	}
}

func TestCVSSRecord(t *testing.T) {
	rel := func(id string, v float64) VulnerabilityMetadata {
		return VulnerabilityMetadata{ID: id, Cvss: []Cvss{{Version: "3.1", Metrics: CvssMetrics{BaseScore: v}}}}
	}
	unscored := VulnerabilityMetadata{ID: "CVE-2026-0009"}
	v4only := VulnerabilityMetadata{ID: "CVE-2026-0001", Cvss: []Cvss{{Version: "4.0", Metrics: CvssMetrics{BaseScore: 9.4}}}}
	v2 := func(r VulnerabilityMetadata) VulnerabilityMetadata {
		r.Cvss = []Cvss{{Version: "2.0", Metrics: CvssMetrics{BaseScore: 5}}}
		return r
	}
	for _, tc := range []struct {
		name    string
		own     VulnerabilityMetadata
		related []VulnerabilityMetadata
		id      string
		want    string // ID of the chosen record
	}{
		{"own score wins", rel("ALAS-1", 5), []VulnerabilityMetadata{rel("CVE-2026-0001", 9)}, "CVE-2026-0001", "ALAS-1"},
		{"related with the reported id", VulnerabilityMetadata{ID: "ALAS-1"}, []VulnerabilityMetadata{rel("CVE-2026-0002", 9.8), rel("CVE-2026-0001", 3.1)}, "CVE-2026-0001", "CVE-2026-0001"},
		{"an unscored record with the reported id beats a scored sibling", VulnerabilityMetadata{ID: "ALAS-1"}, []VulnerabilityMetadata{{ID: "ALAS-1"}, rel("CVE-2026-0002", 9.8)}, "ALAS-1", "ALAS-1"},
		{"a multi-CVE advisory's own score does not cover one of its CVEs", rel("ELSA-1", 9.8), []VulnerabilityMetadata{rel("CVE-2026-0001", 7.5), rel("CVE-2026-0002", 5)}, "CVE-2026-0001", "CVE-2026-0001"},
		{"a single-CVE advisory's own score covers its CVE", rel("GHSA-1", 9.8), []VulnerabilityMetadata{rel("CVE-2026-0001", 7.5)}, "CVE-2026-0001", "GHSA-1"},
		{"a multi-CVE advisory reported under its own id keeps its score", rel("ELSA-1", 9.8), []VulnerabilityMetadata{rel("CVE-2026-0001", 7.5), rel("CVE-2026-0002", 5)}, "ELSA-1", "ELSA-1"},
		{"a multi-CVE advisory's score never covers an unscored CVE of it", rel("GHSA-1", 9.8), []VulnerabilityMetadata{{ID: "CVE-2026-0001"}, rel("CVE-2026-0002", 5)}, "CVE-2026-0001", "CVE-2026-0001"},
		{"one CVE in two related records is still a single-CVE advisory", rel("GHSA-1", 9.8), []VulnerabilityMetadata{{ID: "CVE-2026-0001", Namespace: "nvd:cpe", Cvss: rel("", 7.5).Cvss}, {ID: "CVE-2026-0001", Namespace: "github:language:go"}}, "CVE-2026-0001", "GHSA-1"},
		{"else highest v3", VulnerabilityMetadata{ID: "ALAS-1"}, []VulnerabilityMetadata{rel("CVE-2026-0001", 3.1), rel("CVE-2026-0002", 9.8)}, "ALAS-1", "CVE-2026-0002"},
		{"a reported CVE never takes another CVE's score", VulnerabilityMetadata{ID: "CVE-2026-0001"}, []VulnerabilityMetadata{rel("CVE-2026-0002", 9.8)}, "CVE-2026-0001", "CVE-2026-0001"},
		{"a single-CVE advisory's 2.x yields to its CVE's 3.x", v2(VulnerabilityMetadata{ID: "ALAS-1"}), []VulnerabilityMetadata{rel("CVE-2026-0002", 9.8)}, "ALAS-1", "CVE-2026-0002"},
		{"a multi-CVE advisory's 2.x stays under its own id", v2(VulnerabilityMetadata{ID: "ALAS-1"}), []VulnerabilityMetadata{rel("CVE-2026-0001", 7), rel("CVE-2026-0002", 9.8)}, "ALAS-1", "ALAS-1"},
		{"a 3.x duplicate with the reported id beats a 2.x one", VulnerabilityMetadata{ID: "CVE-2026-0001"}, []VulnerabilityMetadata{v2(VulnerabilityMetadata{ID: "CVE-2026-0001", Namespace: "debian:distro:debian:12"}), {ID: "CVE-2026-0001", Namespace: "nvd:cpe", Cvss: rel("", 7.5).Cvss}}, "CVE-2026-0001", "CVE-2026-0001/nvd:cpe"},
		{"a scored duplicate with the reported id wins", VulnerabilityMetadata{ID: "CVE-2026-0001"}, []VulnerabilityMetadata{{ID: "CVE-2026-0001", Namespace: "debian:distro:debian:12"}, {ID: "CVE-2026-0001", Namespace: "nvd:cpe", Cvss: rel("", 7.5).Cvss}}, "CVE-2026-0001", "CVE-2026-0001/nvd:cpe"},
		{"first on a tie", VulnerabilityMetadata{ID: "ALAS-1"}, []VulnerabilityMetadata{rel("CVE-2026-0001", 7), rel("CVE-2026-0002", 7)}, "ALAS-1", "CVE-2026-0001"},
		{"unscored related records are skipped", VulnerabilityMetadata{ID: "ALAS-1"}, []VulnerabilityMetadata{unscored, rel("CVE-2026-0002", 4)}, "ALAS-1", "CVE-2026-0002"},
		{"nothing scored keeps the own record", VulnerabilityMetadata{ID: "ALAS-1"}, []VulnerabilityMetadata{unscored}, "ALAS-1", "ALAS-1"},
		{"unscored record with the reported id shows no other CVE's score", VulnerabilityMetadata{ID: "ALAS-1"}, []VulnerabilityMetadata{v4only, rel("CVE-2026-0002", 9.8)}, "CVE-2026-0001", "CVE-2026-0001"},
		{"own 2.x-only yields to a related 3.x", v2(VulnerabilityMetadata{ID: "ALAS-1"}), []VulnerabilityMetadata{rel("CVE-2026-0001", 7.5)}, "CVE-2026-0001", "CVE-2026-0001"},
		{"a single-CVE advisory's 2.x beats an unscored record with the reported id", v2(VulnerabilityMetadata{ID: "ALAS-1"}), []VulnerabilityMetadata{v4only}, "CVE-2026-0001", "ALAS-1"},
		{"a multi-CVE advisory's 2.x does not cover an unscored CVE of it", v2(VulnerabilityMetadata{ID: "ALAS-1"}), []VulnerabilityMetadata{v4only, rel("CVE-2026-0002", 9.8)}, "CVE-2026-0001", "CVE-2026-0001"},
		{"own 2.x-only kept without a related 3.x", v2(VulnerabilityMetadata{ID: "ALAS-1"}), []VulnerabilityMetadata{v2(VulnerabilityMetadata{ID: "CVE-2026-0002"})}, "ALAS-1", "ALAS-1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := Match{Vulnerability: Vulnerability{VulnerabilityMetadata: tc.own}, RelatedVulnerabilities: tc.related}
			r := cvssRecord(m, tc.id)
			got := r.ID
			if strings.Contains(tc.want, "/") {
				got += "/" + r.Namespace
			}
			if got != tc.want {
				t.Errorf("record = %s, want %s", got, tc.want)
			}
		})
	}
}

func TestEffectiveDescription(t *testing.T) {
	rel := func(id, d string) VulnerabilityMetadata { return VulnerabilityMetadata{ID: id, Description: d} }
	for _, tc := range []struct {
		name    string
		own     string
		related []VulnerabilityMetadata
		id      string
		want    string
	}{
		{"own wins", "own", []VulnerabilityMetadata{rel("CVE-2026-0001", "a")}, "CVE-2026-0001", "own"},
		{"related with the reported id", " ", []VulnerabilityMetadata{rel("CVE-2026-0002", "b"), rel("CVE-2026-0001", "a")}, "CVE-2026-0001", "a"},
		{"the only related record", "", []VulnerabilityMetadata{rel("CVE-2026-0002", "b")}, "ALAS-1", "b"},
		{"blank related with the reported id stays empty", "", []VulnerabilityMetadata{rel("CVE-2026-0001", " "), rel("CVE-2026-0002", "b")}, "CVE-2026-0001", ""},
		{"a duplicate with the reported id and a text wins", "", []VulnerabilityMetadata{rel("CVE-2026-0001", ""), rel("CVE-2026-0001", "a"), rel("CVE-2026-0002", "b")}, "CVE-2026-0001", "a"},
		{"own is trimmed", " own ", nil, "CVE-2026-0001", "own"},
		{"one CVE in two related records counts as one", "", []VulnerabilityMetadata{{ID: "CVE-2026-0001", Namespace: "nvd:cpe", Description: "text"}, {ID: "CVE-2026-0001", Namespace: "github:language:go"}}, "ALAS-1", "text"},
		{"a reported CVE never takes another CVE's text", "", []VulnerabilityMetadata{rel("CVE-2026-0002", "b")}, "CVE-2026-0001", ""},
		{"several related, none matching, stays empty", "", []VulnerabilityMetadata{rel("CVE-2026-0001", "a"), rel("CVE-2026-0002", "b")}, "ALAS-1", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := Match{Vulnerability: Vulnerability{VulnerabilityMetadata: VulnerabilityMetadata{Description: tc.own}}, RelatedVulnerabilities: tc.related}
			if got := effectiveDescription(m, tc.id); got != tc.want {
				t.Errorf("got %q, want %q", got, tc.want)
			}
		})
	}
}

func TestCWEIDsKeepAllForNonCVEID(t *testing.T) {
	cwes := []CWE{{CVE: "CVE-2021-3580", ID: "CWE-20"}, {CVE: "CVE-2021-20232", ID: "CWE-416"}}
	if got := cweIDs(cwes, "ELSA-2022-9221"); len(got) != 2 {
		t.Errorf("an advisory reported under its own id keeps every CWE, got %q", got)
	}
	// GHSA records name the CVE in cwes[].cve; an entry naming a non-CVE id is
	// kept, so a GHSA reported as its CVE cannot lose its CWEs that way.
	if got := cweIDs([]CWE{{CVE: "GHSA-8jgm-h7xq-8rr6", ID: "CWE-20"}}, "CVE-2024-24790"); len(got) != 1 {
		t.Errorf("non-CVE cve field must not drop the CWE, got %q", got)
	}
}

// With CPE matching on, Grype reports CVE-2026-102554 for guava 33.0.0-jre in
// jenkins/jenkins:2.440-jdk17 twice: nvd:cpe with only a CVSS 4 score first,
// then the GHSA with a 3.1 score. The merged item shows the GHSA's score.
func TestMapDuplicateFillsMissingScore(t *testing.T) {
	v3 := func(v float64) []Cvss {
		return []Cvss{{Version: "3.1", Vector: "CVSS:3.1/x", Metrics: CvssMetrics{BaseScore: v}}}
	}
	v4 := []Cvss{{Version: "4.0", Metrics: CvssMetrics{BaseScore: 8.2}}}
	nvd := Match{Vulnerability: Vulnerability{VulnerabilityMetadata: VulnerabilityMetadata{ID: "CVE-2026-102554", Namespace: "nvd:cpe", Severity: "High", Cvss: v4}},
		Artifact: Package{Name: "guava", Version: "33.0.0-jre"}}
	ghsa := Match{Vulnerability: Vulnerability{VulnerabilityMetadata: VulnerabilityMetadata{ID: "GHSA-xxph-c9ww-hj94", Namespace: "github:language:java", Severity: "Medium",
		Description: "d", CWEs: []CWE{{CVE: "CVE-2026-102554", ID: "CWE-502"}}, Cvss: append(v3(5.9), v4...)}},
		RelatedVulnerabilities: []VulnerabilityMetadata{{ID: "CVE-2026-102554", Cvss: v4}},
		Artifact:               Package{Name: "guava", Version: "33.0.0-jre"}}
	for _, tc := range []struct {
		name    string
		matches []Match
	}{
		{"unscored first", []Match{nvd, ghsa}},
		{"scored first", []Match{ghsa, nvd}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rep := mustMap(t, newTestMapper(), &Document{Matches: tc.matches})
			if len(rep.Vulnerabilities) != 1 {
				t.Fatalf("want one merged item, got %d", len(rep.Vulnerabilities))
			}
			it := rep.Vulnerabilities[0]
			if p := it.PreferredCVSS; p == nil || p.ScoreV3 == nil || *p.ScoreV3 != 5.9 {
				t.Errorf("preferred_cvss = %+v, want 5.9", it.PreferredCVSS)
			}
			if m, _ := it.VendorAttributes[AttrCVSS].(map[string]map[string]any); m["ghsa"]["V3Score"] != 5.9 {
				t.Errorf("CVSS = %v, want ghsa 5.9", it.VendorAttributes[AttrCVSS])
			}
			if it.Description != "d" || len(it.CweIDs) != 1 {
				t.Errorf("description %q, cwe_ids %q must be filled from the duplicate", it.Description, it.CweIDs)
			}
			if it.Severity != harbor.SevHigh {
				t.Errorf("severity = %s, want the higher High in either order", it.Severity)
			}
		})
	}
}

// Without PreferCVE an ALAS relating several CVEs is reported under its own
// id and shows the highest related 3.x score.
func TestMapAdvisoryOwnIDTakesHighestRelatedScore(t *testing.T) {
	m := newTestMapper()
	m.Options.PreferCVE = false
	nvd := func(id string, v float64) VulnerabilityMetadata {
		return VulnerabilityMetadata{ID: id, Namespace: "nvd:cpe", Cvss: []Cvss{{Source: "nvd@nist.gov", Version: "3.1", Metrics: CvssMetrics{BaseScore: v}}}}
	}
	doc := &Document{Matches: []Match{{
		Vulnerability:          Vulnerability{VulnerabilityMetadata: VulnerabilityMetadata{ID: "ALAS-1", Namespace: "amazon:distro:amazonlinux:2", Severity: "High"}},
		RelatedVulnerabilities: []VulnerabilityMetadata{nvd("CVE-2026-0001", 7.5), nvd("CVE-2026-0002", 9.8)},
		Artifact:               Package{Name: "p", Version: "1"},
	}}}
	it := findItem(t, mustMap(t, m, doc), "ALAS-1")
	if p := it.PreferredCVSS; p == nil || *p.ScoreV3 != 9.8 {
		t.Errorf("preferred_cvss = %+v, want 9.8", it.PreferredCVSS)
	}
	if c, _ := it.VendorAttributes[AttrCVSS].(map[string]map[string]any); len(c) != 1 || c["nvd"]["V3Score"] != 9.8 {
		t.Errorf("CVSS = %v, want only nvd 9.8", it.VendorAttributes[AttrCVSS])
	}
}

// ELSA-2022-9221's own text is the package changelog for several CVEs; the
// item reported as CVE-2021-3580 shows that CVE's text instead.
func TestEffectiveDescriptionMultiCVEAdvisory(t *testing.T) {
	m := Match{
		Vulnerability: Vulnerability{VulnerabilityMetadata: VulnerabilityMetadata{ID: "ELSA-2022-9221", Description: "Fixes CVE-2021-20232 and CVE-2021-3580."}},
		RelatedVulnerabilities: []VulnerabilityMetadata{
			{ID: "CVE-2021-3580", Description: "3580 text"}, {ID: "CVE-2021-20232", Description: "20232 text"},
		},
	}
	for id, want := range map[string]string{
		"CVE-2021-3580":  "3580 text",
		"ELSA-2022-9221": "Fixes CVE-2021-20232 and CVE-2021-3580.",
	} {
		if got := effectiveDescription(m, id); got != want {
			t.Errorf("%s: got %q, want %q", id, got, want)
		}
	}
	m.RelatedVulnerabilities[0].Description = ""
	if got := effectiveDescription(m, "CVE-2021-3580"); got != "" {
		t.Errorf("without its own text the CVE stays empty, got %q", got)
	}
	single := Match{Vulnerability: Vulnerability{VulnerabilityMetadata: VulnerabilityMetadata{ID: "GHSA-1", Description: "ghsa text"}},
		RelatedVulnerabilities: []VulnerabilityMetadata{{ID: "CVE-2026-0001", Description: "nvd text"}}}
	if got := effectiveDescription(single, "CVE-2026-0001"); got != "ghsa text" {
		t.Errorf("a single-CVE advisory keeps its own text, got %q", got)
	}
}

// Two duplicates with a 3.x score: the higher one wins in either order.
func TestMapDuplicateHigherScoreWins(t *testing.T) {
	mk := func(ns string, v float64) Match {
		return Match{Vulnerability: Vulnerability{VulnerabilityMetadata: VulnerabilityMetadata{ID: "CVE-2026-0009", Namespace: ns, Severity: "High",
			Cvss: []Cvss{{Source: "s@" + ns, Version: "3.1", Metrics: CvssMetrics{BaseScore: v}}}}}, Artifact: Package{Name: "p", Version: "1"}}
	}
	a, b := mk("nvd:cpe", 7.5), mk("github:language:go", 9.8)
	for _, ms := range [][]Match{{a, b}, {b, a}} {
		it := mustMap(t, newTestMapper(), &Document{Matches: ms}).Vulnerabilities[0]
		if p := it.PreferredCVSS; p == nil || p.ScoreV3 == nil || *p.ScoreV3 != 9.8 {
			t.Errorf("preferred_cvss = %+v, want 9.8", p)
		}
		if c, _ := it.VendorAttributes[AttrCVSS].(map[string]map[string]any); len(c) != 1 || c["s@github:language:go"]["V3Score"] != 9.8 {
			t.Errorf("CVSS = %v, want only the 9.8 source", it.VendorAttributes[AttrCVSS])
		}
	}
}

// Equal scores from different sources resolve the same way in either order.
func TestMapDuplicateEqualScoreIsOrderIndependent(t *testing.T) {
	mk := func(ns, vec string) Match {
		return Match{Vulnerability: Vulnerability{VulnerabilityMetadata: VulnerabilityMetadata{ID: "CVE-2026-0009", Namespace: ns, Severity: "High",
			Cvss: []Cvss{{Version: "3.1", Vector: vec, Metrics: CvssMetrics{BaseScore: 7.5}}}}}, Artifact: Package{Name: "p", Version: "1"}}
	}
	a, b := mk("nvd:cpe", "CVSS:3.1/AV:N"), mk("github:language:go", "CVSS:3.1/AV:L")
	x := mustMap(t, newTestMapper(), &Document{Matches: []Match{a, b}}).Vulnerabilities[0]
	y := mustMap(t, newTestMapper(), &Document{Matches: []Match{b, a}}).Vulnerabilities[0]
	if x.PreferredCVSS.VectorV3 != y.PreferredCVSS.VectorV3 || fmt.Sprint(x.VendorAttributes[AttrCVSS]) != fmt.Sprint(y.VendorAttributes[AttrCVSS]) {
		t.Errorf("order changes the result: %+v %v vs %+v %v", x.PreferredCVSS, x.VendorAttributes[AttrCVSS], y.PreferredCVSS, y.VendorAttributes[AttrCVSS])
	}
}

// Within one record, preferred_cvss and the CVSS attribute take the same
// entry when an empty-source entry precedes a sourced one.
func TestMapPreferredCVSSMatchesAttribute(t *testing.T) {
	doc := &Document{Matches: []Match{{
		Vulnerability: Vulnerability{VulnerabilityMetadata: VulnerabilityMetadata{ID: "CVE-2026-0001", Namespace: "nvd:cpe", Severity: "High",
			Cvss: []Cvss{
				{Version: "3.1", Vector: "CVSS:3.1/A", Metrics: CvssMetrics{BaseScore: 5.0}},
				{Source: "nvd@nist.gov", Version: "3.1", Vector: "CVSS:3.1/B", Metrics: CvssMetrics{BaseScore: 9.8}},
			}}},
		Artifact: Package{Name: "p", Version: "1"},
	}}}
	it := mustMap(t, newTestMapper(), doc).Vulnerabilities[0]
	if p := it.PreferredCVSS; p == nil || p.ScoreV3 == nil || *p.ScoreV3 != 9.8 || p.VectorV3 != "CVSS:3.1/B" {
		t.Errorf("preferred_cvss = %+v, want the nvd 9.8 entry", it.PreferredCVSS)
	}
	if c, _ := it.VendorAttributes[AttrCVSS].(map[string]map[string]any); c["nvd"]["V3Score"] != 9.8 {
		t.Errorf("CVSS = %v", it.VendorAttributes[AttrCVSS])
	}
}

// Merged duplicates take the higher severity in either order, also when the
// scores tie, and the report severity follows.
func TestMapDuplicateHigherSeverityWins(t *testing.T) {
	mk := func(ns, sev string) Match {
		return Match{Vulnerability: Vulnerability{VulnerabilityMetadata: VulnerabilityMetadata{ID: "CVE-2026-0009", Namespace: ns, Severity: sev}},
			Artifact: Package{Name: "p", Version: "1"}}
	}
	a, b := mk("nvd:cpe", "Critical"), mk("github:language:java", "Medium")
	for _, ms := range [][]Match{{a, b}, {b, a}} {
		rep := mustMap(t, newTestMapper(), &Document{Matches: ms})
		if len(rep.Vulnerabilities) != 1 || rep.Vulnerabilities[0].Severity != harbor.SevCritical || rep.Severity != harbor.SevCritical {
			t.Errorf("want one Critical item and a Critical report, got %+v (report %s)", rep.Vulnerabilities, rep.Severity)
		}
	}
}

// Related records are compared by the 3.x score they would show, so the item
// shows the highest of those: CVE-2026-0002 shows nvd's 5.0 (its vendor 9.8
// stays in the CVSS attribute), so CVE-2026-0001's 7.0 wins.
func TestMapAdvisoryComparesShownScores(t *testing.T) {
	m := newTestMapper()
	m.Options.PreferCVE = false
	c := func(src, vec string, v float64) Cvss {
		return Cvss{Source: src, Version: "3.1", Vector: vec, Metrics: CvssMetrics{BaseScore: v}}
	}
	doc := &Document{Matches: []Match{{
		Vulnerability: Vulnerability{VulnerabilityMetadata: VulnerabilityMetadata{ID: "ALAS-1", Namespace: "amazon:distro:amazonlinux:2", Severity: "High"}},
		RelatedVulnerabilities: []VulnerabilityMetadata{
			{ID: "CVE-2026-0001", Cvss: []Cvss{c("nvd@nist.gov", "A", 7.0)}},
			{ID: "CVE-2026-0002", Cvss: []Cvss{c("nvd@nist.gov", "B1", 5.0), c("secalert@example.com", "B2", 9.8)}},
		},
		Artifact: Package{Name: "p", Version: "1"},
	}}}
	it := findItem(t, mustMap(t, m, doc), "ALAS-1")
	if p := it.PreferredCVSS; p == nil || *p.ScoreV3 != 7.0 || p.VectorV3 != "A" {
		t.Errorf("preferred_cvss = %+v, want CVE-2026-0001's 7.0", it.PreferredCVSS)
	}
}

// An unscored advisory whose related CVE has only a 2.x score shows that
// score under either PreferCVE setting; with a 3.x score elsewhere, 3.x wins.
func TestMapUnscoredAdvisoryTakesRelated2xScore(t *testing.T) {
	v2 := func(v float64) []Cvss {
		return []Cvss{{Source: "nvd@nist.gov", Version: "2.0", Vector: "AV:N/AC:L/Au:N/C:P/I:N/A:N", Metrics: CvssMetrics{BaseScore: v}}}
	}
	doc := func(rel ...VulnerabilityMetadata) *Document {
		return &Document{Matches: []Match{{
			Vulnerability:          Vulnerability{VulnerabilityMetadata: VulnerabilityMetadata{ID: "GHSA-aaaa-bbbb-cccc", Namespace: "github:language:java", Severity: "Medium"}},
			RelatedVulnerabilities: rel,
			Artifact:               Package{Name: "p", Version: "1"},
		}}}
	}
	for _, prefer := range []bool{false, true} {
		m := newTestMapper()
		m.Options.PreferCVE = prefer
		it := mustMap(t, m, doc(VulnerabilityMetadata{ID: "CVE-2014-0001", Cvss: v2(5.0)})).Vulnerabilities[0]
		if p := it.PreferredCVSS; p == nil || p.ScoreV2 == nil || *p.ScoreV2 != 5.0 {
			t.Errorf("PreferCVE=%v: preferred_cvss = %+v, want the related 2.x 5.0", prefer, it.PreferredCVSS)
		}
	}
	m := newTestMapper()
	m.Options.PreferCVE = false
	it := mustMap(t, m, doc(
		VulnerabilityMetadata{ID: "CVE-2014-0001", Cvss: v2(9.0)},
		VulnerabilityMetadata{ID: "CVE-2014-0002", Cvss: []Cvss{{Source: "nvd@nist.gov", Version: "3.1", Vector: "CVSS:3.1/X", Metrics: CvssMetrics{BaseScore: 4.0}}}},
	)).Vulnerabilities[0]
	if p := it.PreferredCVSS; p == nil || p.ScoreV3 == nil || *p.ScoreV3 != 4.0 {
		t.Errorf("preferred_cvss = %+v, want the 3.x 4.0 over the 2.x-only 9.0", it.PreferredCVSS)
	}
}

// A CVE match without score or text takes both from an advisory Grype relates
// to it; a related other CVE never supplies them.
func TestMapUnscoredCVETakesRelatedAdvisory(t *testing.T) {
	match := func(rel ...VulnerabilityMetadata) *Document {
		return &Document{Matches: []Match{{
			Vulnerability:          Vulnerability{VulnerabilityMetadata: VulnerabilityMetadata{ID: "CVE-2026-0100", Namespace: "nvd:cpe", Severity: "High"}},
			RelatedVulnerabilities: rel,
			Artifact:               Package{Name: "p", Version: "1"},
		}}}
	}
	ghsa := VulnerabilityMetadata{ID: "GHSA-aaaa-bbbb-cccc", Namespace: "github:language:java", Description: "ghsa text",
		Cvss: []Cvss{{Version: "3.1", Vector: "CVSS:3.1/AV:N", Metrics: CvssMetrics{BaseScore: 7.5}}}}
	it := mustMap(t, newTestMapper(), match(ghsa)).Vulnerabilities[0]
	if p := it.PreferredCVSS; p == nil || p.ScoreV3 == nil || *p.ScoreV3 != 7.5 || it.Description != "ghsa text" {
		t.Errorf("got preferred_cvss %+v, description %q; want the GHSA's 7.5 and text", it.PreferredCVSS, it.Description)
	}
	if c, _ := it.VendorAttributes[AttrCVSS].(map[string]map[string]any); c["ghsa"]["V3Score"] != 7.5 {
		t.Errorf("CVSS = %v, want the ghsa key", it.VendorAttributes[AttrCVSS])
	}
	other := VulnerabilityMetadata{ID: "CVE-2026-0200", Description: "other text",
		Cvss: []Cvss{{Source: "nvd@nist.gov", Version: "3.1", Vector: "CVSS:3.1/X", Metrics: CvssMetrics{BaseScore: 9.8}}}}
	it = mustMap(t, newTestMapper(), match(other)).Vulnerabilities[0]
	if it.PreferredCVSS != nil || it.Description != "" {
		t.Errorf("another CVE leaked: preferred_cvss %+v, description %q", it.PreferredCVSS, it.Description)
	}
}

// A duplicate fills an empty layer, in either order.
func TestMapDuplicateFillsLayer(t *testing.T) {
	a := Match{Vulnerability: Vulnerability{VulnerabilityMetadata: VulnerabilityMetadata{ID: "CVE-2026-0001", Namespace: "nvd:cpe", Severity: "High"}},
		Artifact: Package{Name: "p", Version: "1"}}
	b := a
	b.Vulnerability.Namespace = "github:language:java"
	b.Artifact.Locations = []Location{{LayerID: "sha256:abc"}}
	for _, ms := range [][]Match{{a, b}, {b, a}} {
		it := mustMap(t, newTestMapper(), &Document{Matches: ms}).Vulnerabilities[0]
		if it.Layer == nil || it.Layer.Digest != "sha256:abc" {
			t.Errorf("layer = %+v, want sha256:abc in either order", it.Layer)
		}
	}
}

// With another CVE related too, the advisory may describe several CVEs, so the
// unscored CVE takes neither its text nor its score.
func TestMapUnscoredCVEIgnoresMultiCVEAdvisory(t *testing.T) {
	doc := &Document{Matches: []Match{{
		Vulnerability: Vulnerability{VulnerabilityMetadata: VulnerabilityMetadata{ID: "CVE-2026-0100", Namespace: "nvd:cpe", Severity: "High"}},
		RelatedVulnerabilities: []VulnerabilityMetadata{
			{ID: "ALAS-2026-1", Namespace: "amazon:distro:amazonlinux:2", Description: "Fixes CVE-2026-0100 and CVE-2026-0200.",
				Cvss: []Cvss{{Source: "nvd@nist.gov", Version: "3.1", Vector: "CVSS:3.1/A", Metrics: CvssMetrics{BaseScore: 9.8}}}},
			{ID: "CVE-2026-0200", Description: "other text",
				Cvss: []Cvss{{Source: "nvd@nist.gov", Version: "3.1", Vector: "CVSS:3.1/B", Metrics: CvssMetrics{BaseScore: 5.0}}}},
		},
		Artifact: Package{Name: "p", Version: "1"},
	}}}
	it := mustMap(t, newTestMapper(), doc).Vulnerabilities[0]
	if it.Description != "" || it.PreferredCVSS != nil {
		t.Errorf("got description %q, preferred_cvss %+v; want neither", it.Description, it.PreferredCVSS)
	}
}

// Score and text of an unscored CVE come from one advisory: the best scored
// one, also when an unscored record with the same CVE id is related too.
func TestMapUnscoredCVEAdvisoryIsOneRecord(t *testing.T) {
	ghsa := func(id, text string, v float64) VulnerabilityMetadata {
		return VulnerabilityMetadata{ID: id, Namespace: "github:language:java", Description: text,
			Cvss: []Cvss{{Version: "3.1", Vector: "CVSS:3.1/" + id, Metrics: CvssMetrics{BaseScore: v}}}}
	}
	for name, tc := range map[string]struct {
		ns   string
		rel  []VulnerabilityMetadata
		text string
		v    float64
	}{
		"highest of two advisories": {"nvd:cpe", []VulnerabilityMetadata{ghsa("GHSA-1", "one", 5.0), ghsa("GHSA-2", "two", 9.8)}, "two", 9.8},
		"scored same-id record wins": {"debian:distro:debian:12", []VulnerabilityMetadata{{ID: "CVE-2026-0100", Namespace: "nvd:cpe", Description: "nvd text",
			Cvss: []Cvss{{Source: "nvd@nist.gov", Version: "3.1", Vector: "CVSS:3.1/N", Metrics: CvssMetrics{BaseScore: 5.0}}}}, ghsa("GHSA-1", "ghsa text", 9.8)}, "nvd text", 5.0},
		"same-id text, advisory score": {"debian:distro:debian:12", []VulnerabilityMetadata{{ID: "CVE-2026-0100", Namespace: "nvd:cpe", Description: "nvd text"}, ghsa("GHSA-1", "ghsa text", 7.5)}, "nvd text", 7.5},
		"unscored same-id record":      {"debian:distro:debian:12", []VulnerabilityMetadata{{ID: "CVE-2026-0100", Namespace: "nvd:cpe"}, ghsa("GHSA-1", "ghsa text", 7.5)}, "ghsa text", 7.5},
	} {
		doc := &Document{Matches: []Match{{
			Vulnerability:          Vulnerability{VulnerabilityMetadata: VulnerabilityMetadata{ID: "CVE-2026-0100", Namespace: tc.ns, Severity: "High"}},
			RelatedVulnerabilities: tc.rel,
			Artifact:               Package{Name: "p", Version: "1"},
		}}}
		it := mustMap(t, newTestMapper(), doc).Vulnerabilities[0]
		if p := it.PreferredCVSS; p == nil || p.ScoreV3 == nil || *p.ScoreV3 != tc.v || it.Description != tc.text {
			t.Errorf("%s: got %+v / %q, want %v / %q", name, it.PreferredCVSS, it.Description, tc.v, tc.text)
		}
	}
}

// An empty-source entry fills only the slot a sourced entry of its key left
// empty, and preferred_cvss agrees with the attribute.
func TestTrivyCVSSUnsourcedFillsEmptySlot(t *testing.T) {
	cvss := []Cvss{
		{Source: "nvd@nist.gov", Version: "2.0", Vector: "AV:N/AC:L", Metrics: CvssMetrics{BaseScore: 5.0}},
		{Version: "3.1", Vector: "CVSS:3.1/UNSOURCED", Metrics: CvssMetrics{BaseScore: 9.8}},
		{Version: "2.0", Vector: "AV:L", Metrics: CvssMetrics{BaseScore: 1.0}},
	}
	got := trivyCVSS(cvss, "nvd:cpe")
	if e := got["nvd"]; e["V3Score"] != 9.8 || e["V2Score"] != 5.0 {
		t.Errorf("got %v, want nvd with 3.x 9.8 and the sourced 2.x 5.0", got)
	}
	if p := preferredCVSS(cvss); p == nil || p.ScoreV3 == nil || *p.ScoreV3 != 9.8 || *p.ScoreV2 != 5.0 {
		t.Errorf("preferred_cvss = %+v, want 9.8 and 5.0 like the attribute", p)
	}
}

// One match supplies the score: the better duplicate's attribute replaces
// the item's whole, in either order.
func TestMapDuplicateScoreFromOneMatch(t *testing.T) {
	mk := func(c ...Cvss) Match {
		return Match{Vulnerability: Vulnerability{VulnerabilityMetadata: VulnerabilityMetadata{ID: "CVE-2020-2", Namespace: "nvd:cpe", Severity: "High", Cvss: c}},
			Artifact: Package{Name: "p", Version: "1"}}
	}
	a := mk(Cvss{Source: "nvd@nist.gov", Version: "3.1", Vector: "CVSS:3.1/A", Metrics: CvssMetrics{BaseScore: 7.0}},
		Cvss{Source: "security-advisories@github.com", Version: "3.1", Vector: "CVSS:3.1/G", Metrics: CvssMetrics{BaseScore: 9.0}})
	b := mk(Cvss{Source: "nvd@nist.gov", Version: "3.1", Vector: "CVSS:3.1/B", Metrics: CvssMetrics{BaseScore: 7.5}})
	for _, ms := range [][]Match{{a, b}, {b, a}} {
		it := mustMap(t, newTestMapper(), &Document{Matches: ms}).Vulnerabilities[0]
		c, _ := it.VendorAttributes[AttrCVSS].(map[string]map[string]any)
		if p := it.PreferredCVSS; p == nil || p.ScoreV3 == nil || *p.ScoreV3 != 7.5 || len(c) != 1 || c["nvd"]["V3Score"] != 7.5 {
			t.Errorf("got %+v / %v, want only match b's nvd 7.5", it.PreferredCVSS, c)
		}
	}
}

// Equal preferred scores: the whole attribute breaks the tie, so the result
// does not depend on match order.
func TestMapDuplicateTieComparesAttribute(t *testing.T) {
	mk := func(v float64) Match {
		return Match{Vulnerability: Vulnerability{VulnerabilityMetadata: VulnerabilityMetadata{ID: "GHSA-aaaa-bbbb-cccc", Namespace: "github:language:go", Severity: "High",
			Cvss: []Cvss{
				{Source: "nvd@nist.gov", Version: "3.1", Vector: "AV:N/NVD", Metrics: CvssMetrics{BaseScore: 9.8}},
				{Version: "3.1", Vector: "AV:N/GHSA", Metrics: CvssMetrics{BaseScore: v}},
			}}}, Artifact: Package{Name: "guava", Version: "1.0"}}
	}
	var got []string
	for _, ms := range [][]Match{{mk(7.0), mk(8.0)}, {mk(8.0), mk(7.0)}} {
		it := mustMap(t, newTestMapper(), &Document{Matches: ms}).Vulnerabilities[0]
		b, _ := json.Marshal(it.VendorAttributes[AttrCVSS])
		got = append(got, string(b))
	}
	if got[0] != got[1] {
		t.Errorf("attribute depends on match order: %s vs %s", got[0], got[1])
	}
}

// UUID sources NVD resolves to a CNA get its short name; unknown ones stay
// whole, so distinct sources never share a key.
func TestCVSSSourceKeyUUIDs(t *testing.T) {
	for src, want := range map[string]string{
		"3ff69d7a-14f2-4f67-a097-88dee7810d18": "glibc",
		"0B0CA135-0B70-47E7-9F44-1890C2A1C46C": "redhat-sadp",
		"412d305a-227d-44f9-a262-a31ba44f2aea": "412d305a-227d-44f9-a262-a31ba44f2aea",
	} {
		if got := cvssSourceKey(src, "ubuntu:distro:ubuntu:24.04"); got != want {
			t.Errorf("cvssSourceKey(%q) = %q, want %q", src, got, want)
		}
	}
}
