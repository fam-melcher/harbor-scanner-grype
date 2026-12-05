package grype

import (
	"regexp"
	"strconv"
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
// Lists of zero or one entry are returned unchanged.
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
	if v, ok := fixSameBranch(installed, fixes); ok {
		return v
	}
	return fixes[0]
}

var formatSuffix = regexp.MustCompile(`\s*\([^()]*\)\s*$`)

// fixFromConstraint evaluates a Grype version constraint such as
// ">= 12, < 17.0.21.1||>= 18, < 21.0.13.1 (jvm)" and returns the fix
// version closing the segment that contains installed.
func fixFromConstraint(installed string, fixes []string, constraint string) (string, bool) {
	constraint = strings.TrimSpace(formatSuffix.ReplaceAllString(constraint, ""))
	if constraint == "" {
		return "", false
	}
	for _, seg := range strings.Split(constraint, "||") {
		bounds, ok := parseSegment(seg)
		if !ok {
			return "", false // unparsable: do not guess from part of it
		}
		if !satisfies(installed, bounds) {
			continue
		}
		for _, b := range bounds {
			if b.op != "<" {
				continue
			}
			for _, f := range fixes {
				if compareVersions(f, b.version) == 0 && compareVersions(f, installed) > 0 {
					return f, true
				}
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

func satisfies(v string, bounds []bound) bool {
	for _, b := range bounds {
		c := compareVersions(v, b.version)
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
func fixSameBranch(installed string, fixes []string) (string, bool) {
	major := firstNumber(installed)
	if major == "" {
		return "", false
	}
	best, found := "", false
	for _, f := range fixes {
		if firstNumber(f) != major || compareVersions(f, installed) <= 0 {
			continue
		}
		if !found || compareVersions(f, best) < 0 {
			best, found = f, true
		}
	}
	return best, found
}

func firstNumber(v string) string {
	_, rest := splitEpoch(v)
	for _, t := range tokenize(rest) {
		if t.num {
			return strconv.Itoa(t.n)
		}
	}
	return ""
}

func hasDigit(s string) bool {
	return strings.IndexFunc(s, unicode.IsDigit) >= 0
}

type token struct {
	num bool
	n   int
	s   string
}

// splitEpoch separates a leading "N:" epoch (deb, rpm).
func splitEpoch(v string) (int, string) {
	if i := strings.IndexByte(v, ':'); i > 0 {
		if n, err := strconv.Atoi(v[:i]); err == nil {
			return n, v[i+1:]
		}
	}
	return 0, v
}

// tokenize splits into runs of digits and runs of letters; every other
// character separates. Build metadata after "+" (Java "21.0.13+9-LTS")
// is dropped, since it does not take part in ordering.
func tokenize(v string) []token {
	v = strings.TrimPrefix(strings.ToLower(strings.TrimSpace(v)), "v")
	if i := strings.IndexByte(v, '+'); i >= 0 {
		v = v[:i]
	}
	var toks []token
	var cur []rune
	curNum := false
	flush := func() {
		if len(cur) == 0 {
			return
		}
		s := string(cur)
		if curNum {
			n, err := strconv.Atoi(s)
			if err != nil {
				n = 1<<31 - 1 // absurdly long run: sorts last
			}
			toks = append(toks, token{num: true, n: n, s: s})
		} else {
			toks = append(toks, token{s: s})
		}
		cur = cur[:0]
	}
	for _, r := range v {
		switch {
		case unicode.IsDigit(r):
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
// (semver, Java, apk, deb, rpm, Python). Numeric runs compare numerically,
// missing numeric runs count as 0, a numeric run outranks a letter run, and
// a letter run outranks a missing one. It returns -1, 0 or 1.
func compareVersions(a, b string) int {
	ea, ra := splitEpoch(a)
	eb, rb := splitEpoch(b)
	if ea != eb {
		return cmpInt(ea, eb)
	}
	ta, tb := tokenize(ra), tokenize(rb)
	for i := 0; i < len(ta) || i < len(tb); i++ {
		switch {
		case i >= len(ta):
			if tb[i].num {
				if tb[i].n != 0 {
					return -1
				}
				continue
			}
			return -1
		case i >= len(tb):
			if ta[i].num {
				if ta[i].n != 0 {
					return 1
				}
				continue
			}
			return 1
		case ta[i].num && tb[i].num:
			if c := cmpInt(ta[i].n, tb[i].n); c != 0 {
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
