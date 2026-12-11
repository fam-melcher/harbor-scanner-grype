package grype

import (
	"encoding/json"
	"fmt"
	"os"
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
	if g.PreferredCVSS == nil || g.PreferredCVSS.ScoreV3 == nil {
		t.Errorf("no CVSS on the match itself: preferred_cvss must come from the related CVE, got %+v", g.PreferredCVSS)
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
				{Version: "3.0", Vector: "CVSS:3.0/ignored", Metrics: CvssMetrics{BaseScore: 1.0}},
			},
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
	if len(got) != 2 {
		t.Fatalf("want sources nvd and oracle, got %v", got)
	}
	oracle := got["oracle"]
	if oracle["V3Score"] != 8.1 || oracle["V3Vector"] != "CVSS:3.1/AV:N" || oracle["V2Score"] != nil {
		t.Errorf("oracle = %v", oracle)
	}
	nvd := got["nvd"]
	if nvd["V3Score"] != 7.0 || nvd["V2Score"] != 5.0 || nvd["V2Vector"] != "AV:N/AC:L" {
		t.Errorf("nvd must keep first v3 (source-less entry shares the nvd key) and v2: %v", nvd)
	}
	// Harbor's portal reads {source: {V3Score}} via JSON.
	raw, _ := json.Marshal(findItem(t, rep, "CVE-2026-0002").VendorAttributes)
	var back map[string]map[string]map[string]any
	if err := json.Unmarshal(raw, &back); err != nil || back[AttrCVSS]["nvd"]["V3Score"] != 7.0 {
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
	found := false
	for _, e := range m {
		if e["V3Score"] == 7.5 {
			found = true
		}
	}
	if !found {
		t.Fatalf("vendor_attributes CVSS = %v, want a V3Score 7.5 entry", item.VendorAttributes[AttrCVSS])
	}
}

func TestEffectiveCVSSPrefersOwnThenNVD(t *testing.T) {
	score := func(v float64) []Cvss {
		return []Cvss{{Version: "3.1", Metrics: CvssMetrics{BaseScore: v}}}
	}
	rel := func(ns string, v float64) VulnerabilityMetadata {
		return VulnerabilityMetadata{Namespace: ns, Cvss: score(v)}
	}
	own := Match{Vulnerability: Vulnerability{VulnerabilityMetadata: VulnerabilityMetadata{Cvss: score(5)}},
		RelatedVulnerabilities: []VulnerabilityMetadata{rel("nvd:cpe", 9)}}
	if got := effectiveCVSS(own); got[0].Metrics.BaseScore != 5 {
		t.Fatalf("own cvss must win, got %v", got)
	}
	fb := Match{RelatedVulnerabilities: []VulnerabilityMetadata{rel("github:x", 4), rel("nvd:cpe", 9)}}
	if got := effectiveCVSS(fb); got[0].Metrics.BaseScore != 9 {
		t.Fatalf("nvd:cpe must come first, got %v", got)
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

func TestEffectiveDescriptionOrder(t *testing.T) {
	m := Match{
		Vulnerability: Vulnerability{VulnerabilityMetadata: VulnerabilityMetadata{Description: "own"}},
		RelatedVulnerabilities: []VulnerabilityMetadata{
			{Namespace: "github:x", Description: "gh"}, {Namespace: "nvd:cpe", Description: "nvd"},
		},
	}
	if got := effectiveDescription(m); got != "own" {
		t.Errorf("own wins, got %q", got)
	}
	m.Vulnerability.Description = " "
	if got := effectiveDescription(m); got != "nvd" {
		t.Errorf("nvd:cpe preferred, got %q", got)
	}
	m.RelatedVulnerabilities = m.RelatedVulnerabilities[:1]
	if got := effectiveDescription(m); got != "gh" {
		t.Errorf("any non-empty as last resort, got %q", got)
	}
}

func TestCVSSSourceKey(t *testing.T) {
	for in, want := range map[string]string{
		"134c704f-9b21-4f2e-91b3-4a467353bcc0": "cisa-adp",
		"3FF69D7A-14F2-4F67-A097-88DEE7810D18": "3ff69d7a-14f2-4f67-a097-88dee7810d18",
		"":                                     "nvd",
		"nvd@nist.gov":                         "nvd",
		"other@nist.gov":                       "other@nist.gov",
		"secalert_us@oracle.com":               "oracle",
		"secalert@redhat.com":                  "redhat",
		"security@ubuntu.com":                  "ubuntu",
		"cve_disclosure@tech.gov.sg":           "govtech-sg",
		"security-advisories@github.com":       "github",
		"cvd@cert.pl":                          "cvd@cert.pl",
		"psirt@example.co.uk":                  "psirt@example.co.uk",
		"someone@sub.vendor.com":               "someone@sub.vendor.com",
	} {
		if got := cvssSourceKey(in); got != want {
			t.Errorf("cvssSourceKey(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestTrivyCVSSKeepsDistinctSources(t *testing.T) {
	got := trivyCVSS([]Cvss{
		{Source: "3ff69d7a-14f2-4f67-a097-88dee7810d18", Version: "3.1", Vector: "first", Metrics: CvssMetrics{BaseScore: 5}},
		{Source: "56096609-bc02-44d5-8c89-cc887c27f7bb", Version: "3.1", Vector: "second", Metrics: CvssMetrics{BaseScore: 9}},
		{Source: "cna@security.example.org", Version: "3.1", Vector: "third", Metrics: CvssMetrics{BaseScore: 7}},
		{Source: "cna@security.example.net", Version: "3.1", Vector: "fourth", Metrics: CvssMetrics{BaseScore: 6}},
	})
	if len(got) != 4 || got["56096609-bc02-44d5-8c89-cc887c27f7bb"]["V3Score"] != 9.0 || got["cna@security.example.net"]["V3Score"] != 6.0 {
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
	got := cweIDs([]CWE{{ID: "CWE-79", Source: "nvd@nist.gov"}, {ID: "CWE-79", Source: "security@ubuntu.com"}, {ID: "CWE-20"}})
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
