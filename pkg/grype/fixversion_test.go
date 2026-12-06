package grype

import "testing"

const (
	jdkConstraint = ">= 12, < 17.0.21.1||>= 18, < 21.0.13.1||>= 22, < 25.0.5.1||>= 26, < 27.0.1.1 (jvm)"
	jreConstraint = "< 1.8.0_513||>= 1.9, < 8.0.513||>= 12, < 17.0.21.1||>= 18, < 21.0.13.1||>= 22, < 25.0.5.1||>= 26, < 27.0.1.1||>= 9, < 11.0.33.1 (jvm)"
)

var (
	jdkFixes = []string{"17.0.21.1", "21.0.13.1", "25.0.5.1", "27.0.1.1"}
	jreFixes = []string{"1.8.0_513", "8.0.513", "11.0.33.1", "17.0.21.1", "21.0.13.1", "25.0.5.1", "27.0.1.1"}
)

func TestSelectFixVersion(t *testing.T) {
	tests := []struct {
		name        string
		installed   string
		fixes       []string
		constraints []string
		want        string
	}{
		{"java 21 LTS build", "21.0.13+9-LTS", jdkFixes, []string{jdkConstraint}, "21.0.13.1"},
		{"java 17", "17.0.21", jdkFixes, []string{jdkConstraint}, "17.0.21.1"},
		{"java 25", "25.0.5+9", jdkFixes, []string{jdkConstraint}, "25.0.5.1"},
		{"second list, java 21", "21.0.13+9-LTS", jreFixes, []string{jreConstraint}, "21.0.13.1"},
		{"java 8 by constraint", "1.8.0_512", jreFixes, []string{jreConstraint}, "1.8.0_513"},
		{"java 8 new scheme", "8.0.512", jreFixes, []string{jreConstraint}, "8.0.513"},
		{"java 11", "11.0.32", jreFixes, []string{jreConstraint}, "11.0.33.1"},
		{"no constraint, same branch", "21.0.13+9-LTS", jdkFixes, nil, "21.0.13.1"},
		{"unparsable constraint, same branch", "21.0.13+9-LTS", jdkFixes, []string{"garbage ~~ ??"}, "21.0.13.1"},
		{"unparsable bound", "21.0.13", jdkFixes, []string{">= x y, < 21.0.13.1"}, "21.0.13.1"},
		{"no segment matches, same branch", "19.0.1", []string{"17.0.1", "19.0.2", "21.0.1"}, []string{">= 1, < 2"}, "19.0.2"},
		{"no branch match falls back to first", "30.0.0", jdkFixes, []string{jdkConstraint}, "17.0.21.1"},
		{"already fixed branch skips lower fixes", "21.0.14", jdkFixes, nil, "17.0.21.1"},
		{"single entry", "1.2.13-r1", []string{"1.3.1"}, []string{"< 1.3.1"}, "1.3.1"},
		{"single entry, other branch", "9.9.9", []string{"1.0.0"}, nil, "1.0.0"},
		{"empty list", "1.0", nil, nil, ""},
		{"no installed version", "", jdkFixes, []string{jdkConstraint}, "17.0.21.1"},
		{"apk", "3.5.9-r0", []string{"3.5.10-r0"}, []string{"< 3.5.10-r0"}, "3.5.10-r0"},
		{"apk two branches", "3.5.9-r0", []string{"3.4.12-r0", "3.5.10-r0"}, []string{"< 3.4.12-r0||>= 3.5, < 3.5.10-r0"}, "3.5.10-r0"},
		{"apk two branches, no constraint", "3.5.9-r0", []string{"3.4.12-r0", "3.5.10-r0"}, nil, "3.5.10-r0"},
		{"constraint with upper bound not in list", "21.0.13", []string{"17.0.21.1", "21.0.14"}, []string{">= 18, < 21.0.13.1"}, "21.0.14"},
		{"inclusive upper bound is not a fix", "2.0.0", []string{"1.5.0", "2.0.1"}, []string{">= 2, <= 2.0.0"}, "2.0.1"},
		{"later constraint used", "21.0.13", jdkFixes, []string{"", jdkConstraint}, "21.0.13.1"},
		{"go stdlib prefix", "go1.21.5", []string{"1.20.14", "1.21.7"}, []string{"< 1.20.14||>= 1.21, < 1.21.7 (golang)"}, "1.21.7"},
		{"go stdlib prefix, no constraint", "go1.21.5", []string{"1.20.14", "1.21.7"}, nil, "1.21.7"},
		{"debian security revisions", "1.0-1+deb12u1", []string{"1.0-1+deb11u3", "1.0-1+deb12u2"}, []string{">= 1.0-1+deb12u1, < 1.0-1+deb12u2 (deb)"}, "1.0-1+deb12u2"},
		{"semver pre-release below release", "2.0.0-rc.1", []string{"1.5.0", "2.0.0"}, []string{"< 1.5.0||>= 2.0.0-rc.0, < 2.0.0 (semantic)"}, "2.0.0"},
		{"apk format keeps the first entry", "3.5.10-r1", []string{"3.5.10-r0", "3.5.10-r2"}, []string{"< 3.5.10-r2 (apk)"}, "3.5.10-r0"},
		{"rpm format keeps the first entry", "3:4.19.0-1.el7_5", []string{"4.18.0-1.el7", "4.21.0-1.el7"}, []string{"< 4.21.0-1.el7 (rpm)"}, "4.18.0-1.el7"},
		{"semver pre-release is case-sensitive", "1.0.0-BETA", []string{"1.0.0-alpha", "1.0.1"}, []string{"< 1.0.0-alpha (semantic)"}, "1.0.0-alpha"},
		{"go glued short pre-release", "9.6.0", []string{"9.6.0b2", "9.6.1"}, []string{"< 9.6.0b2||>= 9.6.0, < 9.6.1 (golang)"}, "9.6.1"},
		{"go pre-release is case-sensitive", "v1.0.0-BETA", []string{"1.0.0-alpha", "1.0.1"}, []string{"< 1.0.0-alpha (golang)"}, "1.0.0-alpha"},
		{"java update spelling", "8.0-update302-b08", []string{"8.0.301", "8.0.303"}, []string{"< 8.0.301||>= 8.0.302, < 8.0.303 (jvm)"}, "8.0.303"},
		{"java update spelling, no build", "8.0-update302", []string{"8.0.301", "8.0.303"}, []string{"< 8.0.301||>= 8.0.302, < 8.0.303 (jvm)"}, "8.0.303"},
		{"java legacy with build", "1.8.0_302-b08", []string{"8.0.301", "8.0.303"}, []string{"< 8.0.301||>= 8.0.302, < 8.0.303 (jvm)"}, "8.0.303"},
		{"java legacy and modern scheme", "1.8.0_512", []string{"7.0.401", "8.0.513"}, []string{"< 7.0.401||>= 8, < 8.0.513 (jvm)"}, "8.0.513"},
		{"python public installed, local fix", "2.0.0", []string{"1.5.0", "2.0.0+cgr.2"}, []string{"< 1.5.0||< 2.0.0+cgr.2 (python)"}, "2.0.0+cgr.2"},
		{"python public bound ignores local", "2.0.0+cgr.1", []string{"1.5.0", "2.0.1"}, []string{"< 1.5.0||>= 2.0.0, < 2.0.1 (python)"}, "2.0.1"},
		{"unknown constraint before a valid one", "21.0.13", jdkFixes, []string{"none (unknown)", jdkConstraint}, "21.0.13.1"},
		{"only unsupported formats keep the first entry", "21.0.13", jdkFixes, []string{"none (unknown)"}, "17.0.21.1"},
		{"python epoch is not the major", "0!2.0", []string{"1.9.1", "2.1"}, []string{"garbage (python)"}, "2.1"},
		{"go rc sequence compares numerically", "go1.20rc2", []string{"1.19.5", "1.20rc10", "1.20"}, []string{"< 1.19.5||>= 1.20rc1, < 1.20rc10 (golang)"}, "1.20rc10"},
		{"go glued pre-release", "go1.20rc1", []string{"1.19.5", "1.20"}, []string{"< 1.19.5||>= 1.20beta1, < 1.20 (golang)"}, "1.20"},
		{"python local labels", "2.0.0+cgr.1", []string{"2.0.0+cgr.1", "2.0.0+cgr.2"}, []string{"< 2.0.0+cgr.2 (python)"}, "2.0.0+cgr.2"},
		{"python pre-release", "2.0.0rc1", []string{"1.5.0", "2.0.0"}, []string{"< 1.5.0||>= 2.0.0rc0, < 2.0.0 (python)"}, "2.0.0"},
		{"debian tilde backport", "2.0-1~deb12u1", []string{"1.0-2", "2.0-1"}, []string{"< 1.0-2||>= 2.0-1~deb12u1, < 2.0-1 (deb)"}, "2.0-1"},
		{"semver pre-release identifiers", "2.0.0-alpha.1", []string{"1.5.0", "2.0.0-alpha.beta"}, []string{"< 1.5.0||>= 2.0.0-alpha.0, < 2.0.0-alpha.beta (semantic)"}, "2.0.0-alpha.beta"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := selectFixVersion(tc.installed, tc.fixes, tc.constraints); got != tc.want {
				t.Errorf("selectFixVersion(%q) = %q, want %q", tc.installed, got, tc.want)
			}
		})
	}
}

func TestCompareVersions(t *testing.T) {
	tests := []struct {
		format, a, b string
		want         int
	}{
		{"", "21.0.13+9-LTS", "21.0.13.1", -1},
		{"", "21.0.13+9-LTS", "18", 1},
		{"", "21.0.13+9-LTS", "21.0.13+9", 0},
		{"", "21.0.13-LTS", "21.0.13.1", -1},
		{"", "1.8.0_512", "1.8.0_513", -1},
		{"", "1.9", "1.10", -1},
		{"", "1.0", "1.0.0", 0},
		{"", "3.5.9-r0", "3.5.10-r0", -1},
		{"", "3.5.10-r1", "3.5.10-r0", 1},
		{"", "1:1.0", "2.0", 1},
		{"", "v1.2.3", "1.2.3", 0},
		{"golang", "go1.21.5", "1.21.7", -1},
		{"golang", "go1.21.5", "1.21.5", 0},
		{"deb", "1.0-1+deb11u3", "1.0-1+deb12u1", -1},
		{"deb", "1.0-1+deb12u2", "1.0-1+deb12u1", 1},
		{"semantic", "2.0.0-rc.1", "2.0.0", -1},
		{"semantic", "2.0.0-rc.1", "2.0.0-rc.2", -1},
		{"semantic", "2.0.0-rc.1", "1.9.9", 1},
		{"jvm", "21.0.13-ea", "21.0.13", -1},
		{"apk", "3.5.10-r1", "3.5.10", 1},
		{"deb", "2.0-1~deb12u1", "2.0-1", -1},
		{"deb", "1.0~rc1", "1.0", -1},
		{"deb", "1:1.0-1", "2.0-1", 1},
		{"deb", "1.2.3-1ubuntu0.1", "1.2.3-1ubuntu0.2", -1},
		{"deb", "1.0a", "1.0", 1},
		{"python", "2.0.0rc1", "2.0.0", -1},
		{"python", "2.0.0.dev1", "2.0.0a1", -1},
		{"python", "2.0.0a1", "2.0.0b1", -1},
		{"python", "2.0.0", "2.0.0.post1", -1},
		{"python", "2.0.0a1.dev1", "2.0.0a1", -1},
		{"python", "2.0", "2.0.0", 0},
		{"python", "1.0preview1", "1.0", -1},
		{"python", "1.0-1", "1.0", 1},
		{"python", "1.0.post2", "1.0.post10", -1},
		{"python", "2.0.0+cgr.1", "2.0.0+cgr.2", -1},
		{"python", "2.0.0+cgr.10", "2.0.0+cgr.9", 1},
		{"python", "2.0.0+cgr.1", "2.0.0", 1},
		{"python", "2.0.0+1", "2.0.0+abc", 1},
		{"python", "2.0+20261206135709000000", "2.0+alpha", 1},
		{"semantic", "1.0.0-alpha", "1.0.0-alpha.1", -1},
		{"semantic", "1.0.0-alpha.1", "1.0.0-alpha.beta", -1},
		{"semantic", "1.0.0-beta.2", "1.0.0-beta.11", -1},
		{"semantic", "1.0.0-rc.1", "1.0.0", -1},
		{"semantic", "1.0.0-BETA", "1.0.0-alpha", -1},
		{"semantic", "1.0.0-0", "1.0.0--1", -1},
		{"semantic", "1.0.0-rc.99999999999999999999", "1.0.0-rc.100000000000000000000", -1},
		{"golang", "go1.20rc1", "1.20", -1},
		{"golang", "1.20beta1", "1.20rc1", -1},
		{"golang", "9.6.0b2", "9.6.0", -1},
		{"golang", "1.20rc2", "1.20rc10", -1},
		{"jvm", "1.8.0_512", "8.0.513", -1},
		{"jvm", "1.8.0_513", "8.0.513", 0},
		{"jvm", "8.0-update302-b08", "8.0.302", 0},
		{"golang", "1.20rc2+meta", "1.20rc10", -1},
		{"golang", "go1.20rc2+meta", "1.20", -1},
		{"python", "1.99999999999999999999", "1.100000000000000000000", -1},
		{"python", "99999999999999999999!1.0", "100000000000000000000!0.1", -1},
		{"python", "1.0.post99999999999999999999", "1.0.post100000000000000000000", -1},
		{"python", "1.0.dev99999999999999999999", "1.0", -1},
		{"semantic", "1.99999999999999999999.0", "1.100000000000000000000.0", -1},
		{"deb", "99999999999999999999:1.0", "100000000000000000000:0.1", -1},
		{"", "1.0.0", "1.00.0", 0},
		{"jvm", "8.0-update_302-b08", "8.0.303", -1},
		{"jvm", "1.9.0-ea-b19", "9.0.0", -1},
		{"jvm", "25.0.5.0.3", "25.0.5.1", -1},
	}
	for _, tc := range tests {
		got := compareVersions(tc.format, tc.a, tc.b)
		if got != tc.want {
			t.Errorf("compareVersions(%q,%q,%q) = %d, want %d", tc.format, tc.a, tc.b, got, tc.want)
		}
		if back := compareVersions(tc.format, tc.b, tc.a); back != -tc.want {
			t.Errorf("compareVersions(%q,%q) = %d, want %d (antisymmetry)", tc.b, tc.a, back, -tc.want)
		}
	}
}

func TestFixFromConstraintParsing(t *testing.T) {
	for _, c := range []string{"", "   ", "(jvm)", "< ", ">= 1,", "none"} {
		if v, ok := fixFromConstraint("1.0", []string{"1.1", "2.0"}, c); ok {
			t.Errorf("constraint %q must not yield %q", c, v)
		}
	}
}
