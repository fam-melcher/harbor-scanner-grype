package grype

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/TechPrototyper/harbor-scanner-grype/pkg/harbor"
)

func TestBuildSyftSBOMCommandFormats(t *testing.T) {
	r := NewCLIRunner(CLIOptions{})
	for mt, want := range map[string]string{
		harbor.MediaTypeSPDX:      "registry:harbor.example:8443/lib/app@sha256:0000 -o spdx-json=/tmp/o.json",
		harbor.MediaTypeCycloneDX: "registry:harbor.example:8443/lib/app@sha256:0000 -o cyclonedx-json=/tmp/o.json",
	} {
		cmd, err := r.BuildSyftSBOMCommand(basicReq("Bearer tok"), []SBOMOutput{{mt, "/tmp/o.json"}})
		if err != nil {
			t.Fatal(err)
		}
		if got := strings.Join(cmd.Args, " "); got != want {
			t.Errorf("%s: args = %q, want %q", mt, got, want)
		}
		if v, _ := envValue(cmd.Env, "SYFT_REGISTRY_AUTH_TOKEN"); v != "tok" {
			t.Errorf("token env = %q", v)
		}
		for _, a := range cmd.Args {
			if strings.Contains(a, "tok") && !strings.Contains(a, "/tok") && strings.Contains(a, "Bearer") {
				t.Errorf("credential in argv: %v", cmd.Args)
			}
		}
	}
	if _, err := r.BuildSyftSBOMCommand(basicReq(""), []SBOMOutput{{"text/plain", "/tmp/o.json"}}); err == nil {
		t.Error("unsupported media type must be rejected")
	}
	if _, err := r.BuildSyftSBOMCommand(basicReq("Digest x"), []SBOMOutput{{harbor.MediaTypeSPDX, "/tmp/o.json"}}); err == nil {
		t.Error("unsupported auth scheme must be rejected")
	}
}

func TestBuildSyftSBOMCommandOwnedBinaries(t *testing.T) {
	for _, owned := range []bool{false, true} {
		r := NewCLIRunner(CLIOptions{SyftIncludeOwned: owned, UseHTTP: true})
		cmd, err := r.BuildSyftSBOMCommand(basicReq(""), []SBOMOutput{{harbor.MediaTypeSPDX, "/tmp/o.json"}})
		if err != nil {
			t.Fatal(err)
		}
		v, ok := envValue(cmd.Env, "SYFT_PACKAGE_EXCLUDE_BINARY_OVERLAP_BY_OWNERSHIP")
		if owned && (!ok || v != "false") || !owned && ok {
			t.Errorf("owned=%v: overlap env = %q present=%v", owned, v, ok)
		}
		if v, _ := envValue(cmd.Env, "SYFT_REGISTRY_INSECURE_USE_HTTP"); v != "true" {
			t.Errorf("http env = %q", v)
		}
	}
}

// sbomExec fakes syft by writing content to the -o target.
type sbomExec struct {
	content string
	err     error
	path    string
	mode    os.FileMode
	paths   []string // every -o target
	runs    int
}

func (f *sbomExec) Run(ctx context.Context, name string, args []string, env []string) ([]byte, error) {
	f.runs++
	for i := 0; i+1 < len(args); i++ {
		if args[i] == "-o" {
			_, p, _ := strings.Cut(args[i+1], "=")
			f.paths = append(f.paths, p)
		}
	}
	f.path = f.paths[0]
	if st, err := os.Stat(f.path); err == nil {
		f.mode = st.Mode().Perm()
	}
	if f.err != nil {
		return nil, f.err
	}
	for _, p := range f.paths {
		if err := os.WriteFile(p, []byte(f.content), 0o600); err != nil {
			return nil, err
		}
	}
	return nil, nil
}

func TestSBOMReturnsContentAndCleansUp(t *testing.T) {
	fe := &sbomExec{content: `{"spdxVersion":"SPDX-2.3"}`}
	r := NewCLIRunner(CLIOptions{})
	r.Exec = fe
	out, err := r.SBOM(context.Background(), basicReq(""), []string{harbor.MediaTypeSPDX})
	if err != nil || string(out[harbor.MediaTypeSPDX]) != fe.content {
		t.Fatalf("out=%q err=%v", out, err)
	}
	if fe.mode != 0o600 {
		t.Errorf("temp mode = %v", fe.mode)
	}
	if _, err := os.Stat(fe.path); !os.IsNotExist(err) {
		t.Errorf("temp file must be removed: %v", err)
	}
}

func TestSBOMErrors(t *testing.T) {
	r := NewCLIRunner(CLIOptions{})
	fe := &sbomExec{err: errors.New("syft boom")}
	r.Exec = fe
	if _, err := r.SBOM(context.Background(), basicReq(""), []string{harbor.MediaTypeSPDX}); err == nil || !strings.Contains(err.Error(), "syft boom") {
		t.Fatalf("want syft error, got %v", err)
	}
	if _, err := os.Stat(fe.path); !os.IsNotExist(err) {
		t.Errorf("temp file must be removed after failure: %v", err)
	}
	for _, bad := range []string{"", "not json", "[1,2]", "null"} {
		r.Exec = &sbomExec{content: bad}
		if _, err := r.SBOM(context.Background(), basicReq(""), []string{harbor.MediaTypeCycloneDX}); err == nil {
			t.Errorf("content %q must be rejected", bad)
		}
	}
	if _, err := r.SBOM(context.Background(), basicReq(""), []string{"text/plain"}); err == nil {
		t.Error("unsupported media type must fail")
	}
}

func TestSBOMBothFormatsFromOneCatalog(t *testing.T) {
	fe := &sbomExec{content: `{"x":1}`}
	r := NewCLIRunner(CLIOptions{})
	r.Exec = fe
	out, err := r.SBOM(context.Background(), basicReq(""), []string{harbor.MediaTypeSPDX, harbor.MediaTypeCycloneDX})
	if err != nil {
		t.Fatal(err)
	}
	if fe.runs != 1 || len(fe.paths) != 2 || len(out) != 2 {
		t.Fatalf("runs=%d paths=%v out=%d: want one syft run writing both formats", fe.runs, fe.paths, len(out))
	}
	for _, p := range fe.paths {
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Errorf("temp file %s must be removed: %v", p, err)
		}
	}
}
