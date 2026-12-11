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
	if g.PreferredCVSS != nil {
		t.Errorf("no CVSS on the match itself: preferred_cvss must be nil, got %+v", g.PreferredCVSS)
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

func TestFixVersion(t *testing.T) {
	log4j := []string{"2.3.2", "2.12.4", "2.17.1"}
	suggest := func(v string) MatchDetails { return MatchDetails{Fix: &FixDetails{SuggestedVersion: v}} }
	for _, tc := range []struct {
		name     string
		details  []MatchDetails
		versions []string
		want     string
	}{
		{
			name:     "suggestion wins over the oldest branch",
			details:  []MatchDetails{suggest("2.17.1")},
			versions: log4j,
			want:     "2.17.1",
		},
		{
			name:     "first non-empty suggestion, in detail order",
			details:  []MatchDetails{{}, {Fix: &FixDetails{}}, suggest("2.17.1"), suggest("2.12.4")},
			versions: log4j,
			want:     "2.17.1",
		},
		{
			name:     "no suggestion falls back to the first entry",
			details:  []MatchDetails{{}},
			versions: log4j,
			want:     "2.3.2",
		},
		{
			name:     "no details falls back to the first entry",
			versions: log4j,
			want:     "2.3.2",
		},
		{
			name:    "nothing fixed",
			details: []MatchDetails{{}},
			want:    "",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := Match{MatchDetails: tc.details, Vulnerability: Vulnerability{Fix: Fix{Versions: tc.versions}}}
			if got := fixVersion(m); got != tc.want {
				t.Errorf("got %q, want %q", got, tc.want)
			}
		})
	}
}

// Cut from a real Grype v0.122.1 scan of eclipse-temurin:21.0.13_9-jre:
// fix.versions spans several release lines, suggestedVersion names the
// installed one.
// cwe_ids are not checked: Grype writes cwes[].cwe, the model reads cwes[].id
// (TODO(#3)).
func TestMapFixVersionFromRealGrype(t *testing.T) {
	raw, err := os.ReadFile("testdata/grype-multi-branch.json")
	if err != nil {
		t.Fatal(err)
	}
	var doc Document
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	rep := mustMap(t, newTestMapper(), &doc)
	if len(rep.Vulnerabilities) != 3 {
		t.Fatalf("got %d items %v, want 3", len(rep.Vulnerabilities), ids(rep))
	}
	for id, want := range map[string]string{
		"CVE-2026-114938": "21.0.13.1",
		"CVE-2026-114939": "21.0.13.1",
		"CVE-2026-97054":  "1.27.4", // GO-2026-6859, reported under its CVE
	} {
		if got := findItem(t, rep, id).FixVersion; got != want {
			t.Errorf("%s: fix_version = %q, want %q", id, got, want)
		}
	}
}

// Duplicates merge into one item; a later match with a better fix source
// (suggestion, then fix.versions, then none) supplies fix_version and the fix
// attributes, everything else stays with the first match. The first case is
// what Grype reports with CPE matching on: an NVD match without a fix ahead of
// the GHSA match with one.
func TestMapMergeKeepsBestFix(t *testing.T) {
	const cve, ghsa = "CVE-2026-57281", "GHSA-cfj9-2vgr-hpxp"
	// match builds match n (1, 2); its namespace, matcher and severity name
	// n. id may be a GHSA that PreferCVE rewrites to the CVE.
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
		{"suggestion first, no fix later", []Match{match(1, ghsa, "fixed", fix, fix), match(2, cve, "", "")}, 1, fix},
		{"no fix first, fix.versions later", []Match{match(1, cve, "not-fixed", ""), match(2, ghsa, "fixed", "", fix)}, 2, fix},
		{"winner drops the first match's grype_id and fix_state", []Match{match(1, ghsa, "not-fixed", ""), match(2, cve, "", fix, fix)}, 2, fix},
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
			got, ok := it.VendorAttributes[AttrFixState]
			if want := w.Vulnerability.Fix.State; ok != (want != "") || (ok && got != want) {
				t.Errorf("fix_state = %v, want match %d's %q", got, tc.winner, want)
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
