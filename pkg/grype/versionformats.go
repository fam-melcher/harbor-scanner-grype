package grype

import (
	"regexp"
	"strings"
)

// Format-specific comparisons for the formats in which the generic token
// order is wrong in ways that matter for fix selection: Debian's "~",
// Python's PEP 440 pre-, post- and dev-releases, and SemVer pre-release
// identifiers.

// compareDeb orders Debian versions (epoch already removed) the way dpkg
// does: upstream version first, then the revision after the last "-".
func compareDeb(a, b string) int {
	ua, ra := splitDebRevision(a)
	ub, rb := splitDebRevision(b)
	if c := verrevcmp(ua, ub); c != 0 {
		return c
	}
	return verrevcmp(ra, rb)
}

func splitDebRevision(v string) (upstream, revision string) {
	if i := strings.LastIndexByte(v, '-'); i >= 0 {
		return v[:i], v[i+1:]
	}
	return v, ""
}

// debOrder is dpkg's character weight: "~" sorts before everything, even
// the end of the string, then letters, then other characters.
func debOrder(c byte) int {
	switch {
	case c == '~':
		return -1
	case isDigitByte(c):
		return 0
	case c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z':
		return int(c)
	}
	return int(c) + 256
}

func isDigitByte(c byte) bool { return c >= '0' && c <= '9' }

// cmpBool orders false below true.
func cmpBool(a, b bool) int {
	switch {
	case a == b:
		return 0
	case a:
		return 1
	}
	return -1
}

// isDigits reports a non-empty run of ASCII digits; "-1" or "+1" is not one.
func isDigits(s string) bool {
	for i := 0; i < len(s); i++ {
		if !isDigitByte(s[i]) {
			return false
		}
	}
	return s != ""
}

// compareDigits orders two ASCII digit runs numerically, of any length.
func compareDigits(a, b string) int {
	a, b = strings.TrimLeft(a, "0"), strings.TrimLeft(b, "0")
	if c := cmpInt(len(a), len(b)); c != 0 {
		return c
	}
	return strings.Compare(a, b)
}

// verrevcmp is dpkg's comparison of one version part: alternating runs of
// non-digits (compared by debOrder) and digits (compared numerically).
func verrevcmp(a, b string) int {
	i, j := 0, 0
	for i < len(a) || j < len(b) {
		for (i < len(a) && !isDigitByte(a[i])) || (j < len(b) && !isDigitByte(b[j])) {
			ac, bc := 0, 0
			if i < len(a) {
				ac = debOrder(a[i])
			}
			if j < len(b) {
				bc = debOrder(b[j])
			}
			if ac != bc {
				return cmpInt(ac, bc)
			}
			i++
			j++
		}
		for i < len(a) && a[i] == '0' {
			i++
		}
		for j < len(b) && b[j] == '0' {
			j++
		}
		firstDiff := 0
		for i < len(a) && isDigitByte(a[i]) && j < len(b) && isDigitByte(b[j]) {
			if firstDiff == 0 {
				firstDiff = cmpInt(int(a[i]), int(b[j]))
			}
			i++
			j++
		}
		if i < len(a) && isDigitByte(a[i]) {
			return 1
		}
		if j < len(b) && isDigitByte(b[j]) {
			return -1
		}
		if firstDiff != 0 {
			return firstDiff
		}
	}
	return 0
}

var pep440Re = regexp.MustCompile(`^v?(?:(\d+)!)?(\d+(?:\.\d+)*)` +
	`(?:[-_.]?(a|alpha|b|beta|c|rc|pre|preview)[-_.]?(\d+)?)?` +
	`(?:-(\d+)|[-_.]?(post|rev|r)[-_.]?(\d+)?)?` +
	`(?:[-_.]?(dev)[-_.]?(\d+)?)?` +
	`(?:\+([a-z0-9]+(?:[-_.][a-z0-9]+)*))?$`)

// pep440 holds a parsed Python version. Numbers stay digit strings and
// compare with compareDigits, so no component can overflow.
type pep440 struct {
	epoch   string
	release []string
	preRank int // -1 dev-only release, 0 a, 1 b, 2 rc, 3 final
	preN    string
	hasPost bool
	post    string
	hasDev  bool
	dev     string
	local   []string
}

func parsePEP440(v string) (pep440, bool) {
	m := pep440Re.FindStringSubmatch(strings.ToLower(strings.TrimSpace(v)))
	if m == nil {
		return pep440{}, false
	}
	num := func(s string) string {
		if s = strings.TrimLeft(s, "0"); s == "" {
			return "0"
		}
		return s
	}
	p := pep440{epoch: num(m[1]), preRank: 3}
	for _, part := range strings.Split(m[2], ".") {
		p.release = append(p.release, num(part))
	}
	switch m[3] {
	case "a", "alpha":
		p.preRank = 0
	case "b", "beta":
		p.preRank = 1
	case "c", "rc", "pre", "preview":
		p.preRank = 2
	}
	p.preN = num(m[4])
	p.hasPost = m[5] != "" || m[6] != ""
	if p.hasPost {
		p.post = num(m[5] + m[7])
	}
	if m[10] != "" {
		p.local = strings.FieldsFunc(m[10], func(r rune) bool { return r == '.' || r == '-' || r == '_' })
	}
	if m[8] != "" {
		p.hasDev, p.dev = true, num(m[9])
		if m[3] == "" && !p.hasPost {
			p.preRank = -1 // 1.0.dev1 sorts before 1.0a1
		}
	}
	return p, true
}

// comparePEP440 orders Python versions; ok is false when either side is
// not a PEP 440 version.
func comparePEP440(a, b string) (int, bool) {
	pa, okA := parsePEP440(a)
	pb, okB := parsePEP440(b)
	if !okA || !okB {
		return 0, false
	}
	if c := compareDigits(pa.epoch, pb.epoch); c != 0 {
		return c, true
	}
	for i := 0; i < len(pa.release) || i < len(pb.release); i++ {
		x, y := "0", "0"
		if i < len(pa.release) {
			x = pa.release[i]
		}
		if i < len(pb.release) {
			y = pb.release[i]
		}
		if c := compareDigits(x, y); c != 0 {
			return c, true
		}
	}
	if c := cmpInt(pa.preRank, pb.preRank); c != 0 {
		return c, true
	}
	if c := compareDigits(pa.preN, pb.preN); c != 0 {
		return c, true
	}
	// No post-release sorts below any post-release.
	if c := cmpBool(pa.hasPost, pb.hasPost); c != 0 {
		return c, true
	}
	if c := compareDigits(pa.post, pb.post); c != 0 {
		return c, true
	}
	// A dev release sorts below the same version without one.
	if c := cmpBool(pb.hasDev, pa.hasDev); c != 0 {
		return c, true
	}
	if c := compareDigits(pa.dev, pb.dev); c != 0 {
		return c, true
	}
	// A local label ("+cgr.1") sorts after its public version.
	return compareLocal(pa.local, pb.local), true
}

// pep440Public removes a local label ("2.0.0+cgr.1" -> "2.0.0").
func pep440Public(v string) string {
	if i := strings.IndexByte(v, '+'); i >= 0 {
		return v[:i]
	}
	return v
}

// compareLocal orders PEP 440 local labels segment by segment: numeric
// segments numerically and above alphanumeric ones, which compare
// lexically; with an equal prefix the longer label is greater.
func compareLocal(a, b []string) int {
	for i := 0; i < len(a) && i < len(b); i++ {
		numA, numB := isDigits(a[i]), isDigits(b[i])
		switch {
		case numA && numB:
			if c := compareDigits(a[i], b[i]); c != 0 {
				return c
			}
		case numA:
			return 1
		case numB:
			return -1
		default:
			if c := strings.Compare(a[i], b[i]); c != 0 {
				return c
			}
		}
	}
	return cmpInt(len(a), len(b))
}

// compareSemverPre orders SemVer pre-release strings ("alpha.1", "rc.2"):
// dot-separated identifiers, numeric ones numerically and below
// alphanumeric ones, and a shorter list below a longer one it prefixes.
func compareSemverPre(a, b string) int {
	pa, pb := strings.Split(a, "."), strings.Split(b, ".")
	for i := 0; i < len(pa) && i < len(pb); i++ {
		numA, numB := isDigits(pa[i]), isDigits(pb[i])
		switch {
		case numA && numB:
			if c := compareDigits(pa[i], pb[i]); c != 0 {
				return c
			}
		case numA:
			return -1
		case numB:
			return 1
		default:
			if c := strings.Compare(pa[i], pb[i]); c != 0 {
				return c
			}
		}
	}
	return cmpInt(len(pa), len(pb))
}
