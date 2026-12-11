package grype

import (
	"encoding/json"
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
//   - one item per (id, package, version); duplicates are merged (see
//     below)
//   - severity mapped 1:1 (Critical/High/Medium/Low/Negligible/Unknown)
//   - fix_version = Grype's suggestedVersion (the smallest fix above the
//     installed version), else the first fix.versions entry, else empty
//   - links = dataSource first, then urls, deduplicated, in order
//   - description from the vulnerability (unless it is an advisory relating
//     several CVEs and the item is reported as one of them), else from the
//     related one with the reported id, else, for a non-CVE id, from the
//     related one when all share one id, else, for an unscored CVE, from
//     the advisory cveAdvisory picks, else empty
//   - preferred_cvss from the first CVSS 3.x and first CVSS 2.x entry of one
//     record, see cvssRecord
//   - vendor_attributes["CVSS"] in Trivy's shape, which Harbor's portal
//     renders in its CVSS3 column; sources Grype leaves empty are keyed by
//     the record's namespace
//   - cwe_ids from cwes, empty and repeated IDs dropped; for a finding
//     reported as a CVE, entries naming another CVE are dropped too
//   - duplicates merge: a later match with a better score (3.x over 2.x over
//     none, then the higher one) supplies preferred_cvss and the CVSS
//     attribute, the higher severity wins, and an empty description,
//     layer or cwe_ids is filled; one with a better
//     fix source supplies the fix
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
			fillFromDuplicate(&items[i], newItem(match, id, m.Options.StatusFromFix))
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
	scores := cvssRecord(match, id)
	fixVersion := suggestedFixVersion(match.MatchDetails, v.Fix.Versions)
	item := harbor.VulnerabilityItem{
		ID:               id,
		Pkg:              a.Name,
		Version:          a.Version,
		FixVersion:       fixVersion,
		Severity:         MapSeverity(v.Severity),
		Description:      effectiveDescription(match, id),
		Links:            matchLinks(match),
		Layer:            layerFrom(a.Locations),
		PreferredCVSS:    preferredCVSS(scores.Cvss),
		CweIDs:           cweIDs(v.CWEs, id),
		VendorAttributes: vendorAttributes(v, scores, a, match.MatchDetails, id),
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

func vendorAttributes(v Vulnerability, scores VulnerabilityMetadata, a Package, details []MatchDetails, id string) map[string]any {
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
	if c := trivyCVSS(scores.Cvss, scores.Namespace); c != nil {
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

// fillFromDuplicate completes an item from a later match with the same id,
// package and version. With CPE matching on, Grype can report an NVD match
// with only a CVSS 4 score next to a GHSA match with a 3.x one: the score of
// the duplicate replaces the item's when it ranks higher (3.x over 2.x only
// over none, then the higher base score), preferred_cvss and the CVSS
// attribute together; the higher severity wins too, so a Harbor policy on
// severity does not depend on match order. Like cvssRecord, one match
// supplies the score: the better duplicate's attribute replaces the item's
// whole, sources only the other match lists are not merged in. An empty
// description, CWE list or layer is filled. Fills take the first non-empty
// value in match order; everything else stays with the first match.
func fillFromDuplicate(item *harbor.VulnerabilityItem, dup harbor.VulnerabilityItem) {
	if better(dup, *item) {
		item.PreferredCVSS = dup.PreferredCVSS
		if c, ok := dup.VendorAttributes[AttrCVSS]; ok {
			item.VendorAttributes[AttrCVSS] = c
		} else {
			delete(item.VendorAttributes, AttrCVSS) // defensive: unreachable today
		}
	}
	if dup.Severity.Rank() > item.Severity.Rank() {
		item.Severity = dup.Severity
	}
	if item.Description == "" {
		item.Description = dup.Description
	}
	if len(item.CweIDs) == 0 {
		item.CweIDs = dup.CweIDs
	}
	if item.Layer == nil {
		item.Layer = dup.Layer
	}
}

// better reports whether item a's score ranks above item b's: by scoreRank,
// then the higher 3.x, then the higher 2.x base score, and on a full tie by
// the smaller vector and CVSS source keys, so the result does not depend on
// the order of Grype's matches.
func better(a, b harbor.VulnerabilityItem) bool {
	if ra, rb := scoreRank(a.PreferredCVSS), scoreRank(b.PreferredCVSS); ra != rb || ra == 0 {
		return ra > rb
	}
	pa, pb := a.PreferredCVSS, b.PreferredCVSS
	for _, s := range [][2]*float64{{pa.ScoreV3, pb.ScoreV3}, {pa.ScoreV2, pb.ScoreV2}} {
		va, vb := -1.0, -1.0
		if s[0] != nil {
			va = *s[0]
		}
		if s[1] != nil {
			vb = *s[1]
		}
		if va != vb {
			return va > vb
		}
	}
	return tieKey(a) < tieKey(b)
}

// tieKey orders items with equal scores: their vectors, then their whole
// CVSS attribute (JSON with sorted keys), so the same set of matches always
// keeps the same attribute, whatever their order.
func tieKey(it harbor.VulnerabilityItem) string {
	attr, _ := json.Marshal(it.VendorAttributes[AttrCVSS])
	return strings.Join([]string{it.PreferredCVSS.VectorV3, it.PreferredCVSS.VectorV2, string(attr)}, "\x00")
}

// scoreRank orders preferred_cvss values: 2 with a 3.x score, 1 with only a
// 2.x one, 0 without.
func scoreRank(d *harbor.CVSSDetails) int {
	switch {
	case d == nil:
		return 0
	case d.ScoreV3 != nil:
		return 2
	case d.ScoreV2 != nil:
		return 1
	}
	return 0
}

// effectiveDescription returns the vulnerability's own description. When it
// is empty (distro namespaces such as alpine:distro or ubuntu:distro carry
// none), it takes a related vulnerability whose ID is the reported id, else,
// for an id that is not a CVE, the related one when all related records share
// one ID. Otherwise it stays empty rather than show another CVE's text.
func effectiveDescription(match Match, id string) string {
	own := match.Vulnerability.VulnerabilityMetadata
	// An advisory relating several CVEs describes all of them; a finding
	// reported as one of them takes that CVE's own text, or none.
	ownCovers := own.ID == id || relatedCVEs(match) <= 1
	if d := strings.TrimSpace(own.Description); d != "" && ownCovers {
		return d
	}
	rel := match.RelatedVulnerabilities
	single := len(rel) > 0
	for _, r := range rel {
		single = single && r.ID == rel[0].ID
	}
	for _, r := range rel {
		d := strings.TrimSpace(r.Description)
		if d != "" && (r.ID == id || (single && !strings.HasPrefix(id, "CVE-"))) {
			return d
		}
	}
	if a := cveAdvisory(match, id); a != nil {
		return strings.TrimSpace(a.Description)
	}
	return ""
}

// cveAdvisory returns the advisory (GHSA, ALAS, ...) that supplies the score
// and, failing a same-id text, the description of a CVE match with neither: only when the match is the
// reported CVE itself, neither it nor a related record with its id has a
// score, and no other CVE is related (an advisory may then describe several
// CVEs). Among the related records that are not CVEs, the best shown score
// wins (see shownBetter), the first on a tie; without scores, the first with
// text. The score comes from this record; the text too, unless a related
// record with the reported id has text (it describes the same CVE). Text is
// never taken from another advisory than the one chosen here, even when the
// chosen one has none, so score and text stay one record's.
func cveAdvisory(match Match, id string) *VulnerabilityMetadata {
	own := match.Vulnerability.VulnerabilityMetadata
	if own.ID != id || !strings.HasPrefix(id, "CVE-") || hasScore(own.Cvss) {
		return nil
	}
	var adv *VulnerabilityMetadata
	for i := range match.RelatedVulnerabilities {
		r := &match.RelatedVulnerabilities[i]
		if strings.HasPrefix(r.ID, "CVE-") {
			if r.ID != id || hasScore(r.Cvss) {
				return nil
			}
			continue
		}
		if adv == nil || shownBetter(r.Cvss, adv.Cvss) ||
			(!hasScore(adv.Cvss) && !hasScore(r.Cvss) && strings.TrimSpace(adv.Description) == "" && strings.TrimSpace(r.Description) != "") {
			adv = r
		}
	}
	return adv
}

// cvssRecord returns the record whose CVSS the item reports:
//   - the vulnerability itself when it has a 3.x score and is either the
//     reported id or relates at most one CVE (a GHSA or GO advisory scores
//     its single CVE);
//   - else a related vulnerability whose ID is the reported id (if there are
//     several, one with a 3.x score, else one with any score), which decides
//     alone, unless it has no score and the vulnerability, relating at most
//     one CVE, has a 2.x one;
//   - else, when the reported id is not a CVE (an ALAS, ELSA or GHSA id) and
//     the vulnerability has no score, or only a 2.x one while relating a
//     single CVE, the related one with the best shown score (see
//     shownBetter: 3.x over 2.x only, then higher), the first on a tie; a
//     2.x-only related score is taken only when the advisory has no score;
//   - else the vulnerability itself.
//
// So a finding reported as a CVE never shows another CVE's score.
func cvssRecord(match Match, id string) VulnerabilityMetadata {
	own := match.Vulnerability.VulnerabilityMetadata
	if maxV3(own.Cvss) >= 0 && (own.ID == id || relatedCVEs(match) <= 1) {
		return own
	}
	if a := cveAdvisory(match, id); a != nil && hasScore(a.Cvss) {
		return *a
	}
	var byID, best *VulnerabilityMetadata
	for i := range match.RelatedVulnerabilities {
		r := &match.RelatedVulnerabilities[i]
		switch {
		case r.ID == id:
			if byID == nil || shownV3(r.Cvss) > shownV3(byID.Cvss) || (!hasScore(byID.Cvss) && hasScore(r.Cvss)) {
				byID = r
			}
		case hasScore(r.Cvss) && (best == nil || shownBetter(r.Cvss, best.Cvss)):
			best = r
		}
	}
	switch {
	case byID != nil && (hasScore(byID.Cvss) || !hasScore(own.Cvss) || relatedCVEs(match) > 1):
		// The record with the reported id is that CVE's own data, so it wins
		// over advisories even with only a 2.x score. An advisory relating
		// several CVEs scores none of them alone, so an unscored record with
		// the reported id stays unscored.
		return *byID
	case byID == nil && best != nil && !strings.HasPrefix(id, "CVE-") &&
		(!hasScore(own.Cvss) || (relatedCVEs(match) == 1 && maxV3(best.Cvss) >= 0)):
		return *best
	}
	return own
}

// relatedCVEs counts the distinct CVE ids among the related vulnerabilities.
func relatedCVEs(match Match) int {
	seen := map[string]bool{}
	for _, r := range match.RelatedVulnerabilities {
		if strings.HasPrefix(r.ID, "CVE-") {
			seen[r.ID] = true
		}
	}
	return len(seen)
}

// shownBetter reports whether entries a would show a better score than b:
// 3.x over 2.x only, then the higher 3.x, then the higher 2.x; the first wins
// a tie.
func shownBetter(a, b []Cvss) bool {
	pa, pb := preferredCVSS(a), preferredCVSS(b)
	if ra, rb := scoreRank(pa), scoreRank(pb); ra != rb {
		return ra > rb
	}
	if pa == nil {
		return false
	}
	for _, s := range [][2]*float64{{pa.ScoreV3, pb.ScoreV3}, {pa.ScoreV2, pb.ScoreV2}} {
		if s[0] != nil && s[1] != nil && *s[0] != *s[1] {
			return *s[0] > *s[1]
		}
	}
	return false
}

// shownV3 returns the 3.x score preferred_cvss would show for these entries,
// -1 without one; records are compared by it, so the chosen record's shown
// score is the highest shown score.
func shownV3(cvss []Cvss) float64 {
	if d := preferredCVSS(cvss); d != nil && d.ScoreV3 != nil {
		return *d.ScoreV3
	}
	return -1
}

// maxV3 returns the highest CVSS 3.x base score, -1 without one.
func maxV3(cvss []Cvss) float64 {
	m := -1.0
	for _, c := range cvss {
		if strings.HasPrefix(c.Version, "3.") && c.Metrics.BaseScore > m {
			m = c.Metrics.BaseScore
		}
	}
	return m
}

func hasScore(cvss []Cvss) bool {
	for _, c := range cvss {
		if strings.HasPrefix(c.Version, "3.") || strings.HasPrefix(c.Version, "2.") {
			return true
		}
	}
	return false
}

// sourcedFirst returns the entries with a source before those without, each
// in Grype's order, so preferred_cvss and the CVSS attribute agree and a key
// derived from the namespace never displaces the source it is named after.
func sourcedFirst(cvss []Cvss) []Cvss {
	out := make([]Cvss, 0, len(cvss))
	for _, c := range cvss {
		if strings.TrimSpace(c.Source) != "" {
			out = append(out, c)
		}
	}
	for _, c := range cvss {
		if strings.TrimSpace(c.Source) == "" {
			out = append(out, c)
		}
	}
	return out
}

// preferredCVSS picks the first CVSS 3.x and first CVSS 2.x score, entries
// with a source first;
// nil when the match carries none.
func preferredCVSS(cvss []Cvss) *harbor.CVSSDetails {
	var d harbor.CVSSDetails
	for _, c := range sourcedFirst(cvss) {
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

func cweIDs(cwes []CWE, id string) []string {
	ids := make([]string, 0, len(cwes))
	seen := map[string]bool{}
	for _, c := range cwes {
		if c.ID == "" || seen[c.ID] {
			continue
		}
		// An advisory relating several CVEs lists each CVE's CWEs; a finding
		// reported as one of them keeps only its own.
		if strings.HasPrefix(id, "CVE-") && strings.HasPrefix(c.CVE, "CVE-") && c.CVE != id {
			continue
		}
		seen[c.ID] = true
		ids = append(ids, c.ID)
	}
	return ids
}

// AttrCVSS is the vendor attribute Harbor's portal renders in its CVSS3
// column (it iterates the map and prints each entry's V3Score), using
// Trivy's shape: {source: {V3Score, V3Vector, V2Score, V2Vector}}.
const AttrCVSS = "CVSS"

// trivyCVSS builds the vendor_attributes["CVSS"] value: one entry per
// source with the first CVSS 3.x and 2.x metrics it reported. The portal
// shows each entry's V3Score, so sources without a 3.x score are left out;
// nil when nothing remains. namespace is that of the record the scores
// came from, for sources Grype leaves empty.
func trivyCVSS(cvss []Cvss, namespace string) map[string]map[string]any {
	out := map[string]map[string]any{}
	// Entries with a source come first, so an empty-source entry only fills
	// a slot (3.x or 2.x) the sourced entries of its key left empty, as in
	// preferredCVSS; the two always agree.
	for _, c := range sourcedFirst(cvss) {
		key := cvssSourceKey(c.Source, namespace)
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
	for k, e := range out {
		if e["V3Score"] == nil {
			delete(out, k)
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
	// CNAs NVD lists by UUID (names from NVD's source API).
	"0b0ca135-0b70-47e7-9f44-1890c2a1c46c": "redhat-sadp",
	"3ff69d7a-14f2-4f67-a097-88dee7810d18": "glibc",
	"36c7be3b-2937-45df-85ea-ca7133ea542c": "herodevs",
	"309f9ea4-e3e9-4c6c-b79d-e8eb01244f2c": "turansec",
	"98a521c5-3a3e-4e2b-bc27-002067e0463c": "systemd",
	"91579145-5d7b-4cc5-b925-a0262ff19630": "bouncycastle",
	"ce714d77-add3-4f53-aff5-83d477b104bb": "openjs",
	"56096609-bc02-44d5-8c89-cc887c27f7bb": "gnutls",
	"f86ef6dc-4d3a-42ad-8f28-e6d5547a5007": "postgresql",
	"22e2d327-25fe-45d7-9f0c-dcd23b7108df": "seal",
}

// cvssSourceKey maps a Grype CVSS source to the key shown in Harbor's CVSS3
// column: a short name for well-known sources, else the source as Grype
// reports it (lower-cased), so distinct sources keep distinct keys (compared
// case-insensitively; a source literally named like a derived key, such as
// "ghsa", would share it). Grype leaves the source empty for GitHub advisory
// and distro scores; those are keyed by the namespace of the record they came
// from: github:* -> "ghsa", <distro>:distro:* -> the distro, nvd:* -> "nvd",
// anything else -> "grype".
func cvssSourceKey(source, namespace string) string {
	s := strings.ToLower(strings.TrimSpace(source))
	if s != "" {
		if k, ok := knownSources[s]; ok {
			return k
		}
		return s
	}
	parts := strings.Split(strings.ToLower(namespace), ":")
	switch {
	case parts[0] == "github":
		return "ghsa"
	case parts[0] == "nvd":
		return "nvd"
	case len(parts) > 1 && parts[1] == "distro" && parts[0] != "":
		return parts[0]
	}
	return "grype"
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
