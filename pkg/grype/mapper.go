package grype

import (
	"sort"
	"strings"
	"time"

	"github.com/TechPrototyper/harbor-scanner-grype/pkg/harbor"
)

// MapperOptions tune the translation from a Grype Document to a Harbor
// ScanReport.
type MapperOptions struct {
	// PreferCVE replaces non-CVE identifiers (e.g. GHSA-...) with the
	// first related CVE so Harbor CVE allowlists apply. The original ID is
	// kept in vendor_attributes["grype_id"]. Default true.
	PreferCVE bool
	// StatusFromFix sets each item's status from Grype's fix info (see
	// fixStatus), so a changed fix state or fix version reaches Harbor.
	StatusFromFix bool
}

// DefaultMapperOptions returns the recommended options.
func DefaultMapperOptions() MapperOptions { return MapperOptions{PreferCVE: true, StatusFromFix: true} }

// Mapper converts Grype output into Harbor reports.
type Mapper struct {
	Options MapperOptions
	Scanner harbor.Scanner // reported in every ScanReport
	Now     func() time.Time
}

// NewMapper builds a Mapper with DefaultMapperOptions and time.Now.
func NewMapper(scanner harbor.Scanner) *Mapper {
	return &Mapper{Options: DefaultMapperOptions(), Scanner: scanner, Now: time.Now}
}

// Vendor attribute keys written by Map.
const (
	AttrPURL      = "purl"
	AttrNamespace = "namespace"
	AttrMatcher   = "matcher"
	AttrGrypeID   = "grype_id"
	AttrFixState  = "fix_state"
)

// Map translates doc into a ScanReport for artifact. Rules (see
// docs/ARCHITECTURE.md, "Mapping"):
//   - one item per (id, package, version); duplicates are merged, links
//     unioned, first layer kept
//   - severity mapped 1:1 (Critical/High/Medium/Low/Negligible/Unknown)
//   - fix_version = Grype's suggestedVersion (the smallest fix above the
//     installed version), else the first fix.versions entry, else empty
//   - links = dataSource first, then urls, deduplicated, in order
//   - preferred_cvss from the first CVSS 3.x and first CVSS 2.x entry
//   - vendor_attributes["CVSS"] in Trivy's shape, which Harbor's portal
//     renders in its CVSS3 column
//   - cwe_ids from cwes, empty IDs dropped
//   - report.Severity = highest item severity, SevUnknown if no items
//   - items sorted by severity (desc), then id (asc), then package
func (m *Mapper) Map(doc *Document, artifact harbor.Artifact) *harbor.ScanReport {
	items := make([]harbor.VulnerabilityItem, 0, len(doc.Matches))
	index := make(map[itemKey]int, len(doc.Matches))
	rank := make([]int, 0, len(doc.Matches)) // per item: fixRank of its fix
	for _, match := range doc.Matches {
		id := pickID(match, m.Options.PreferCVE)
		key := itemKey{ID: id, Pkg: match.Artifact.Name, Version: match.Artifact.Version}
		if i, ok := index[key]; ok {
			items[i].Links = unionLinks(items[i].Links, matchLinks(match))
			if r := fixRank(match); r > rank[i] {
				// A duplicate with a better fix source supplies the fix, its
				// status and the attributes describing where it came from.
				w := newItem(match, id, m.Options.StatusFromFix)
				items[i].FixVersion, items[i].Status, rank[i] = w.FixVersion, w.Status, r
				for _, k := range []string{AttrFixState, AttrMatcher, AttrNamespace, AttrGrypeID} {
					if v, ok := w.VendorAttributes[k]; ok {
						items[i].VendorAttributes[k] = v
					} else {
						delete(items[i].VendorAttributes, k)
					}
				}
			}
			continue
		}
		index[key] = len(items)
		items = append(items, newItem(match, id, m.Options.StatusFromFix))
		rank = append(rank, fixRank(match))
	}
	sort.Slice(items, func(i, j int) bool {
		if items[i].Severity.Rank() != items[j].Severity.Rank() {
			return items[i].Severity.Rank() > items[j].Severity.Rank()
		}
		if items[i].ID != items[j].ID {
			return items[i].ID < items[j].ID
		}
		return items[i].Pkg < items[j].Pkg
	})
	severity := harbor.SevUnknown
	for _, item := range items {
		if item.Severity.Rank() > severity.Rank() {
			severity = item.Severity
		}
	}
	return &harbor.ScanReport{
		GeneratedAt:     m.Now(),
		Artifact:        artifact,
		Scanner:         m.Scanner,
		Severity:        severity,
		Vulnerabilities: items,
	}
}

// MapSeverity converts a Grype severity string to Harbor's Severity.
// Matching is case-insensitive; anything unknown becomes SevUnknown.
func MapSeverity(s string) harbor.Severity {
	switch strings.ToLower(s) {
	case "critical":
		return harbor.SevCritical
	case "high":
		return harbor.SevHigh
	case "medium":
		return harbor.SevMedium
	case "low":
		return harbor.SevLow
	case "negligible":
		return harbor.SevNegligible
	default:
		return harbor.SevUnknown
	}
}

// itemKey identifies one merged vulnerability item.
type itemKey struct {
	ID      string
	Pkg     string
	Version string
}

// pickID returns the report item's ID: the match's own ID, or — when
// PreferCVE is set and the ID is not a CVE — the first related CVE.
func pickID(match Match, preferCVE bool) string {
	id := match.Vulnerability.ID
	if !preferCVE || strings.HasPrefix(id, "CVE-") {
		return id
	}
	for _, rel := range match.RelatedVulnerabilities {
		if strings.HasPrefix(rel.ID, "CVE-") {
			return rel.ID
		}
	}
	return id
}

func newItem(match Match, id string, statusFromFix bool) harbor.VulnerabilityItem {
	v := match.Vulnerability
	a := match.Artifact
	cvss := effectiveCVSS(match)
	fixVersion := suggestedFixVersion(match.MatchDetails, v.Fix.Versions)
	item := harbor.VulnerabilityItem{
		ID:               id,
		Pkg:              a.Name,
		Version:          a.Version,
		FixVersion:       fixVersion,
		Severity:         MapSeverity(v.Severity),
		Description:      effectiveDescription(match),
		Links:            matchLinks(match),
		Layer:            layerFrom(a.Locations),
		PreferredCVSS:    preferredCVSS(cvss),
		CweIDs:           cweIDs(v.CWEs),
		VendorAttributes: vendorAttributes(v, cvss, a, match.MatchDetails, id),
	}
	if statusFromFix {
		item.Status = fixStatus(v.Fix.State, fixVersion)
	}
	return item
}

// fixStatus renders Grype's fix info as a short Harbor status. Harbor
// updates a stored finding on a rescan only when severity or status
// changed, so the fix state and version are folded into the status.
func fixStatus(state, fixVersion string) string {
	switch strings.ToLower(state) {
	case "fixed":
		if fixVersion != "" {
			return "fixed in " + fixVersion
		}
	case "not-fixed":
		return "not fixed"
	case "wont-fix":
		return "won't fix"
	}
	return "unknown"
}

func vendorAttributes(v Vulnerability, cvss []Cvss, a Package, details []MatchDetails, id string) map[string]any {
	attrs := map[string]any{}
	if a.PURL != "" {
		attrs[AttrPURL] = a.PURL
	}
	if v.Namespace != "" {
		attrs[AttrNamespace] = v.Namespace
	}
	if len(details) > 0 && details[0].Matcher != "" {
		attrs[AttrMatcher] = details[0].Matcher
	}
	if v.Fix.State != "" {
		attrs[AttrFixState] = v.Fix.State
	}
	if v.ID != "" && v.ID != id {
		attrs[AttrGrypeID] = v.ID
	}
	if c := trivyCVSS(cvss); c != nil {
		attrs[AttrCVSS] = c
	}
	return attrs
}

// matchLinks collects a match's links in priority order — the
// vulnerability's dataSource, then its urls, then each related
// vulnerability's dataSource and urls — deduplicated.
func matchLinks(match Match) []string {
	links := make([]string, 0)
	add := func(s string) {
		if s == "" {
			return
		}
		for _, l := range links {
			if l == s {
				return
			}
		}
		links = append(links, s)
	}
	v := match.Vulnerability
	add(v.DataSource)
	for _, u := range v.URLs {
		add(u)
	}
	for _, rel := range match.RelatedVulnerabilities {
		add(rel.DataSource)
		for _, u := range rel.URLs {
			add(u)
		}
	}
	return links
}

// unionLinks appends links from src to dst that are not already present.
func unionLinks(dst, src []string) []string {
	for _, l := range src {
		found := false
		for _, d := range dst {
			if d == l {
				found = true
				break
			}
		}
		if !found {
			dst = append(dst, l)
		}
	}
	return dst
}

func layerFrom(locations []Location) *harbor.Layer {
	if len(locations) > 0 && locations[0].LayerID != "" {
		return &harbor.Layer{Digest: locations[0].LayerID}
	}
	return nil
}

// effectiveDescription returns the vulnerability's own description, or, when
// it is empty (distro namespaces such as alpine:distro or ubuntu:distro carry
// none), the description of a related vulnerability, nvd:cpe first.
func effectiveDescription(match Match) string {
	if d := match.Vulnerability.Description; strings.TrimSpace(d) != "" {
		return d
	}
	var other string
	for _, rel := range match.RelatedVulnerabilities {
		if strings.TrimSpace(rel.Description) == "" {
			continue
		}
		if rel.Namespace == "nvd:cpe" {
			return rel.Description
		}
		if other == "" {
			other = rel.Description
		}
	}
	return other
}

// effectiveCVSS returns the vulnerability's own CVSS list, or, when it has
// no 3.x/2.x entry (Ubuntu and other distro namespaces often carry none),
// the CVSS of the related vulnerabilities, those from the nvd:cpe
// namespace first.
func effectiveCVSS(match Match) []Cvss {
	if hasScore(match.Vulnerability.Cvss) {
		return match.Vulnerability.Cvss
	}
	var nvd, other []Cvss
	for _, rel := range match.RelatedVulnerabilities {
		if rel.Namespace == "nvd:cpe" {
			nvd = append(nvd, rel.Cvss...)
		} else {
			other = append(other, rel.Cvss...)
		}
	}
	if related := append(nvd, other...); hasScore(related) {
		return related
	}
	return match.Vulnerability.Cvss
}

func hasScore(cvss []Cvss) bool {
	for _, c := range cvss {
		if strings.HasPrefix(c.Version, "3.") || strings.HasPrefix(c.Version, "2.") {
			return true
		}
	}
	return false
}

// preferredCVSS picks the first CVSS 3.x and first CVSS 2.x score;
// nil when the match carries none.
func preferredCVSS(cvss []Cvss) *harbor.CVSSDetails {
	var d harbor.CVSSDetails
	for _, c := range cvss {
		score := c.Metrics.BaseScore
		switch {
		case strings.HasPrefix(c.Version, "3.") && d.ScoreV3 == nil:
			d.ScoreV3 = &score
			d.VectorV3 = c.Vector
		case strings.HasPrefix(c.Version, "2.") && d.ScoreV2 == nil:
			d.ScoreV2 = &score
			d.VectorV2 = c.Vector
		}
	}
	if d.ScoreV3 == nil && d.ScoreV2 == nil {
		return nil
	}
	return &d
}

func cweIDs(cwes []CWE) []string {
	ids := make([]string, 0, len(cwes))
	seen := map[string]bool{}
	for _, c := range cwes {
		if c.ID != "" && !seen[c.ID] {
			seen[c.ID] = true
			ids = append(ids, c.ID)
		}
	}
	return ids
}

// AttrCVSS is the vendor attribute Harbor's portal renders in its CVSS3
// column (it iterates the map and prints each entry's V3Score), using
// Trivy's shape: {source: {V3Score, V3Vector, V2Score, V2Vector}}.
const AttrCVSS = "CVSS"

// trivyCVSS builds the vendor_attributes["CVSS"] value: one entry per
// source with the first CVSS 3.x and 2.x metrics it reported. Sources
// without any score are left out; nil when nothing remains.
func trivyCVSS(cvss []Cvss) map[string]map[string]any {
	out := map[string]map[string]any{}
	for _, c := range cvss {
		key := cvssSourceKey(c.Source)
		e := out[key]
		if e == nil {
			e = map[string]any{}
		}
		switch {
		case strings.HasPrefix(c.Version, "3.") && e["V3Score"] == nil:
			e["V3Score"], e["V3Vector"] = c.Metrics.BaseScore, c.Vector
		case strings.HasPrefix(c.Version, "2.") && e["V2Score"] == nil:
			e["V2Score"], e["V2Vector"] = c.Metrics.BaseScore, c.Vector
		}
		if len(e) > 0 {
			out[key] = e
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// knownSources maps well-known CVSS sources to short readable keys for
// Harbor's CVSS3 column. Each key names exactly one source.
var knownSources = map[string]string{
	"nvd@nist.gov":                         "nvd",
	"134c704f-9b21-4f2e-91b3-4a467353bcc0": "cisa-adp", // CISA ADP (Vulnrichment)
	"secalert_us@oracle.com":               "oracle",
	"secalert@redhat.com":                  "redhat",
	"security@ubuntu.com":                  "ubuntu",
	"cve_disclosure@tech.gov.sg":           "govtech-sg",
	"security-advisories@github.com":       "github",
	"cve@mitre.org":                        "mitre",
	"disclosure@vulncheck.com":             "vulncheck",
	"help@fluidattacks.com":                "fluidattacks",
}

// cvssSourceKey maps a Grype CVSS source to the key shown in Harbor's CVSS3
// column: known sources by table ("nvd", "cisa-adp", "redhat", ...), "nvd"
// for an empty source, else the source as Grype reports it (lower-cased),
// so distinct sources never share a key.
func cvssSourceKey(source string) string {
	s := strings.ToLower(strings.TrimSpace(source))
	if s == "" {
		return "nvd"
	}
	if k, ok := knownSources[s]; ok {
		return k
	}
	return s
}

// suggestedFixVersion returns the first non-empty suggestedVersion across the
// match details: the smallest fix above the installed version, as reported by
// Grype (v0.89 and later). Without one it falls back to the first fix.versions
// entry, which for a list spanning several release lines is the oldest line's
// fix.
func suggestedFixVersion(details []MatchDetails, versions []string) string {
	for _, d := range details {
		if d.Fix != nil && d.Fix.SuggestedVersion != "" {
			return d.Fix.SuggestedVersion
		}
	}
	if len(versions) > 0 {
		return versions[0]
	}
	return ""
}

// fixRank ranks a match's fix source: 2 suggestion, 1 fix.versions only, 0 none.
func fixRank(match Match) int {
	for _, d := range match.MatchDetails {
		if d.Fix != nil && d.Fix.SuggestedVersion != "" {
			return 2
		}
	}
	if len(match.Vulnerability.Fix.Versions) > 0 {
		return 1
	}
	return 0
}
