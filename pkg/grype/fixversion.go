package grype

import (
	"regexp"
	"strings"
	"unicode"
)

// selectFixVersion picks, from a vulnerability's fix.versions, the version
// that applies to the installed package. Grype lists the fix of every
// affected branch (e.g. 17.0.21.1, 21.0.13.1, 25.0.5.1 for openjdk), so
// the first entry is only right for the oldest branch.
//
// Order of preference:
//  1. the upper bound of the version-constraint segment the installed
//     version satisfies, when it is one of the fix versions;
//  2. the smallest fix version above the installed one that shares its
//     first numeric component;
//  3. the first fix version.
//
// Lists of zero or one entry are returned unchanged. Steps 1 and 2 run only
// for version formats compared faithfully here (see comparedFormat); for
// any other format the first entry is kept, as before.
func selectFixVersion(installed string, fixes []string, constraints []string) string {
	switch len(fixes) {
	case 0:
		return ""
	case 1:
		return fixes[0]
	}
	if installed == "" {
		return fixes[0]
	}
	for _, c := range constraints {
		if v, ok := fixFromConstraint(installed, fixes, c); ok {
			return v
		}
	}
	format, ok := fallbackFormat(constraints)
	if !ok {
		return fixes[0]
	}
	if v, ok := fixSameBranch(installed, fixes, format); ok {
		return v
	}
	return fixes[0]
}

var formatSuffix = regexp.MustCompile(`\s*\(([^()]*)\)\s*$`)

// constraintFormat returns the version format Grype appends to a
// constraint, lower-cased ("jvm", "deb", "semantic", ...), or "".
func constraintFormat(constraint string) string {
	if m := formatSuffix.FindStringSubmatch(constraint); m != nil {
		return strings.ToLower(strings.TrimSpace(m[1]))
	}
	return ""
}

// comparedFormat reports the version formats this file orders the way
// Grype does: Java, SemVer, Go, Debian and Python. "" (no format named)
// uses the generic order. Others, such as apk and rpm, have rules
// (_alpha, ~, ^, missing epochs) that are not implemented here.
func comparedFormat(format string) bool {
	switch format {
	case "", "jvm", "semantic", "semver", "golang", "go", "deb", "dpkg", "python", "pep440":
		return true
	}
	return false
}

// fallbackFormat returns the format for the same-branch fallback: the
// first compared format any constraint names, or "" when none names a
// format. ok is false when formats are named but none is compared here.
func fallbackFormat(constraints []string) (format string, ok bool) {
	unsupported := false
	for _, c := range constraints {
		f := constraintFormat(c)
		switch {
		case f == "":
		case comparedFormat(f):
			return f, true
		default:
			unsupported = true
		}
	}
	return "", !unsupported
}

// fixFromConstraint evaluates a Grype version constraint such as
// ">= 12, < 17.0.21.1||>= 18, < 21.0.13.1 (jvm)" and returns the fix
// version closing the segment that contains installed.
func fixFromConstraint(installed string, fixes []string, constraint string) (string, bool) {
	format := constraintFormat(constraint)
	if !comparedFormat(format) {
		return "", false
	}
	constraint = strings.TrimSpace(formatSuffix.ReplaceAllString(constraint, ""))
	if constraint == "" {
		return "", false
	}
	for _, seg := range strings.Split(constraint, "||") {
		bounds, ok := parseSegment(seg)
		if !ok {
			return "", false // unparsable: do not guess from part of it
		}
		if !satisfies(format, installed, bounds) {
			continue
		}
		for _, b := range bounds {
			if b.op != "<" {
				continue
			}
			// Equal fixes can be spelled differently (Java "1.8.0_513" and
			// "8.0.513"); prefer the spelling of the installed version.
			var match string
			for _, f := range fixes {
				if compareVersions(format, f, b.version) != 0 || compareVersions(format, f, installed) <= 0 {
					continue
				}
				if match == "" || firstNumber("", f) == firstNumber("", installed) {
					match = f
				}
				if firstNumber("", f) == firstNumber("", installed) {
					break
				}
			}
			if match != "" {
				return match, true
			}
		}
	}
	return "", false
}

type bound struct{ op, version string }

var constraintOps = []string{">=", "<=", "!=", "==", ">", "<", "="}

func parseSegment(seg string) ([]bound, bool) {
	var out []bound
	for _, part := range strings.Split(seg, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			return nil, false
		}
		op := "="
		for _, o := range constraintOps {
			if strings.HasPrefix(part, o) {
				op = o
				part = strings.TrimSpace(strings.TrimPrefix(part, o))
				break
			}
		}
		if op == "==" {
			op = "="
		}
		if part == "" || strings.ContainsAny(part, " \t") || !hasDigit(part) {
			return nil, false
		}
		out = append(out, bound{op, part})
	}
	return out, len(out) > 0
}

func satisfies(format, v string, bounds []bound) bool {
	for _, b := range bounds {
		w := v
		if (format == "python" || format == "pep440") && !strings.Contains(b.version, "+") {
			// Like Grype: a public bound ignores the installed local label.
			w = pep440Public(v)
		}
		c := compareVersions(format, w, b.version)
		var ok bool
		switch b.op {
		case ">=":
			ok = c >= 0
		case ">":
			ok = c > 0
		case "<=":
			ok = c <= 0
		case "<":
			ok = c < 0
		case "!=":
			ok = c != 0
		default:
			ok = c == 0
		}
		if !ok {
			return false
		}
	}
	return true
}

// fixSameBranch returns the smallest fix greater than installed that shares
// its first numeric component.
func fixSameBranch(installed string, fixes []string, format string) (string, bool) {
	major := firstNumber(format, installed)
	if major == "" {
		return "", false
	}
	best, found := "", false
	for _, f := range fixes {
		if firstNumber(format, f) != major || compareVersions(format, f, installed) <= 0 {
			continue
		}
		if !found || compareVersions(format, f, best) < 0 {
			best, found = f, true
		}
	}
	return best, found
}

func firstNumber(format, v string) string {
	if format == "python" || format == "pep440" {
		if p, ok := parsePEP440(v); ok {
			return p.release[0]
		}
	}
	_, rest := splitEpoch(v)
	for _, t := range tokenize(normalize(format, rest)) {
		if t.num {
			return t.s
		}
	}
	return ""
}

func hasDigit(s string) bool {
	return strings.IndexFunc(s, unicode.IsDigit) >= 0
}

// token is a run of digits (num, s without leading zeros, "0" for zero)
// or a run of letters.
type token struct {
	num bool
	s   string
}

// splitEpoch separates a leading "N:" epoch (deb, rpm).
func splitEpoch(v string) (string, string) {
	if i := strings.IndexByte(v, ':'); i > 0 && isDigits(v[:i]) {
		return v[:i], v[i+1:]
	}
	return "0", v
}

// trimPrefix removes a leading "v" or Go's "go"
// ("go1.21.5") in front of a digit.
func trimPrefix(v string) string {
	v = strings.TrimSpace(v)
	lower := strings.ToLower(v)
	for _, p := range []string{"go", "v"} {
		if rest, ok := strings.CutPrefix(lower, p); ok && rest != "" && unicode.IsDigit(rune(rest[0])) {
			return v[len(p):]
		}
	}
	return v
}

// goPrerelease matches Go toolchain versions with a glued pre-release tag
// ("1.20rc1", "1.21beta2").
var goPrerelease = regexp.MustCompile(`^(\d+(?:\.\d+)*)([A-Za-z]+)\.?(\d*)$`)

// JVM spellings, as Grype v0.122.1 normalizes them (grype/version/jvm_version.go):
// pre-JEP 223 "1.8.0_302-b08" -> "8.0.302+8", and "8.0-update302-b08" -> "8.0.302+8".
var (
	preJep223Java = regexp.MustCompile(`^1\.(\d+)(?:\.(\d+))?(?:[_u-](?:update)?_?(\d+))?(?:-([^b][^-]+))?(?:-b(\d+))?`)
	modernJava    = regexp.MustCompile(`^(\d+)(?:\.(\d+)(?:\.(\d+)((?:\.\d+)*))?)?(?:[_u-](?:update)?_?(\d+))?(?:-([^b][^-]+))?(?:-b(\d+))?`)
)

// normalizeJVM rewrites a JVM version the way Grype does, so update and
// build suffixes are not mistaken for pre-releases.
func normalizeJVM(v string) string {
	trim := func(s string) string {
		if s == "0" {
			return s
		}
		return strings.TrimLeft(s, "0")
	}
	var major, minor, patch, pre, build string
	var extra []string
	if strings.HasPrefix(v, "1.") {
		m := preJep223Java.FindStringSubmatch(v)
		if m == nil {
			return v
		}
		major, minor, patch, pre, build = trim(m[1]), trim(m[2]), trim(m[3]), trim(m[4]), trim(m[5])
		if patch == "" {
			patch = "0"
		}
	} else {
		m := modernJava.FindStringSubmatch(v)
		if m == nil {
			return v
		}
		major, minor, patch, pre, build = trim(m[1]), trim(m[2]), trim(m[3]), trim(m[6]), trim(m[7])
		if (patch == "" || patch == "0") && m[5] != "" {
			patch = trim(m[5])
		}
		for _, e := range strings.Split(strings.TrimPrefix(m[4], "."), ".") {
			if e != "" {
				if e = trim(e); e == "" {
					e = "0"
				}
				extra = append(extra, e)
			}
		}
	}
	if minor == "" {
		minor = "0"
	}
	segs := []string{major, minor}
	if patch != "" {
		segs = append(append(segs, patch), extra...)
	}
	out := strings.Join(segs, ".")
	if pre != "" {
		out += "-" + pre
	}
	if build != "" {
		out += "+" + build
	}
	return out
}

// keepsPlus reports formats in which "+" is part of the ordered version
// (Debian "1.0-1+deb12u1", RPM). Elsewhere "+" starts build metadata
// (semver, Java "21.0.13+9-LTS"), which does not take part in ordering.
func keepsPlus(format string) bool {
	switch format {
	case "deb", "dpkg", "rpm":
		return true
	}
	return false
}

// hasPrerelease reports semver-like formats, in which a "-" suffix marks
// a pre-release that sorts below the release ("2.0.0-rc.1" < "2.0.0").
// Distro formats are excluded: there "-r1" or "-1" is a revision.
func hasPrerelease(format string) bool {
	switch format {
	case "semantic", "semver", "golang", "go", "jvm":
		return true
	}
	return false
}

// normalize prepares a version for tokenizing: prefix removed and, where
// the format allows, build metadata after "+" dropped.
func normalize(format, v string) string {
	v = trimPrefix(v)
	if !hasPrerelease(format) {
		// SemVer-like pre-release identifiers are case-sensitive.
		v = strings.ToLower(v)
	}
	switch format {
	case "golang", "go":
		// Build metadata first, so "1.20rc2+meta" is still recognized.
		v, _, _ = strings.Cut(v, "+")
		// "1.20rc2" -> "1.20-rc.2", so the sequence number compares
		// numerically (rc.2 < rc.10).
		if m := goPrerelease.FindStringSubmatch(v); m != nil {
			v = m[1] + "-" + m[2]
			if m[3] != "" {
				v += "." + m[3]
			}
		}
	case "jvm":
		v = normalizeJVM(v)
	}
	if !keepsPlus(format) {
		if i := strings.IndexByte(v, '+'); i >= 0 {
			v = v[:i]
		}
	}
	return v
}

// tokenize splits into runs of digits and runs of letters; every other
// character separates.
func tokenize(v string) []token {
	var toks []token
	var cur []rune
	curNum := false
	flush := func() {
		if len(cur) == 0 {
			return
		}
		s := string(cur)
		if curNum {
			if s = strings.TrimLeft(s, "0"); s == "" {
				s = "0"
			}
			toks = append(toks, token{num: true, s: s})
		} else {
			toks = append(toks, token{s: s})
		}
		cur = cur[:0]
	}
	for _, r := range v {
		switch {
		case r >= '0' && r <= '9':
			if len(cur) > 0 && !curNum {
				flush()
			}
			curNum = true
			cur = append(cur, r)
		case unicode.IsLetter(r):
			if len(cur) > 0 && curNum {
				flush()
			}
			curNum = false
			cur = append(cur, r)
		default:
			flush()
		}
	}
	flush()
	return toks
}

// compareVersions orders two version strings of the formats Grype reports
// (semver, Go, Java, apk, deb, rpm, Python); format is Grype's name for it,
// "" when unknown. Debian versions follow dpkg, Python versions PEP 440.
// Otherwise numeric runs compare numerically, missing numeric runs count
// as 0, a numeric run outranks a letter run, and a letter run outranks a
// missing one; in semver-like formats a "-" pre-release sorts below the
// release, by SemVer's identifier rules. It returns -1, 0 or 1.
func compareVersions(format, a, b string) int {
	ea, ra := splitEpoch(a)
	eb, rb := splitEpoch(b)
	if c := compareDigits(ea, eb); c != 0 {
		return c
	}
	switch format {
	case "deb", "dpkg":
		return compareDeb(strings.TrimSpace(ra), strings.TrimSpace(rb))
	case "python", "pep440":
		if c, ok := comparePEP440(ra, rb); ok {
			return c
		}
	}
	ra, rb = normalize(format, ra), normalize(format, rb)
	if !hasPrerelease(format) {
		return compareTokens(tokenize(ra), tokenize(rb))
	}
	ca, pa, hasA := strings.Cut(ra, "-")
	cb, pb, hasB := strings.Cut(rb, "-")
	if c := compareTokens(tokenize(ca), tokenize(cb)); c != 0 {
		return c
	}
	switch {
	case hasA && !hasB:
		return -1
	case !hasA && hasB:
		return 1
	}
	return compareSemverPre(pa, pb)
}

func compareTokens(ta, tb []token) int {
	for i := 0; i < len(ta) || i < len(tb); i++ {
		switch {
		case i >= len(ta):
			if tb[i].num {
				if tb[i].s != "0" {
					return -1
				}
				continue
			}
			return -1
		case i >= len(tb):
			if ta[i].num {
				if ta[i].s != "0" {
					return 1
				}
				continue
			}
			return 1
		case ta[i].num && tb[i].num:
			if c := compareDigits(ta[i].s, tb[i].s); c != 0 {
				return c
			}
		case ta[i].num:
			return 1
		case tb[i].num:
			return -1
		default:
			if c := strings.Compare(ta[i].s, tb[i].s); c != 0 {
				return c
			}
		}
	}
	return 0
}

func cmpInt(a, b int) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	}
	return 0
}

// versionConstraints collects the found.versionConstraint strings of a
// match's details.
func versionConstraints(details []MatchDetails) []string {
	var out []string
	for _, d := range details {
		if m, ok := d.Found.(map[string]any); ok {
			if s, ok := m["versionConstraint"].(string); ok && s != "" {
				out = append(out, s)
			}
		}
	}
	return out
}
