package grype

import (
	"context"
	"encoding/base64"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/TechPrototyper/harbor-scanner-grype/pkg/harbor"
)

type fakeExec struct {
	stdout  []byte
	err     error
	delay   time.Duration
	gotName string
	gotArgs []string
	gotEnv  []string
	calls   int
}

func (f *fakeExec) Run(ctx context.Context, name string, args []string, env []string) ([]byte, error) {
	f.calls++
	f.gotName, f.gotArgs, f.gotEnv = name, args, env
	if f.delay > 0 {
		select {
		case <-time.After(f.delay):
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	return f.stdout, f.err
}

func basicReq(auth string) harbor.ScanRequest {
	return harbor.ScanRequest{
		Registry: harbor.Registry{URL: "https://harbor.example:8443/", Authorization: auth},
		Artifact: harbor.Artifact{Repository: "lib/app", Digest: "sha256:0000", MimeType: harbor.MimeTypeOCIArtifact},
	}
}

func envValue(env []string, key string) (string, bool) {
	for _, e := range env {
		if strings.HasPrefix(e, key+"=") {
			return strings.TrimPrefix(e, key+"="), true
		}
	}
	return "", false
}

func TestImageRef(t *testing.T) {
	ref, err := ImageRef(basicReq(""))
	if err != nil {
		t.Fatal(err)
	}
	if ref != "harbor.example:8443/lib/app@sha256:0000" {
		t.Fatalf("ref = %q", ref)
	}
	if _, err := ImageRef(harbor.ScanRequest{}); err == nil {
		t.Fatal("empty request must be an error")
	}
	if _, err := ImageRef(harbor.ScanRequest{Registry: harbor.Registry{URL: "http://h"}, Artifact: harbor.Artifact{Repository: "r"}}); err == nil {
		t.Fatal("missing digest must be an error")
	}
}

func TestNewCLIRunnerDefaults(t *testing.T) {
	r := NewCLIRunner(CLIOptions{})
	if r.Opts.Path != "grype" || r.Opts.Timeout != 5*time.Minute || r.Exec == nil {
		t.Fatalf("defaults not applied: %+v", r.Opts)
	}
	if _, ok := r.Exec.(OSExecer); !ok {
		t.Fatalf("default Exec must be OSExecer, got %T", r.Exec)
	}
}

func TestBuildCommandBasicAuth(t *testing.T) {
	r := NewCLIRunner(CLIOptions{})
	cred := base64.StdEncoding.EncodeToString([]byte("robot$scanner:s3cr3t"))
	cmd, err := r.BuildCommand(basicReq("Basic " + cred))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(cmd.Args, " ") != "registry:harbor.example:8443/lib/app@sha256:0000 -o json" {
		t.Fatalf("args = %v", cmd.Args)
	}
	for key, want := range map[string]string{
		EnvAuthAuthority:  "harbor.example:8443",
		EnvAuthUsername:   "robot$scanner",
		EnvAuthPassword:   "s3cr3t",
		EnvDBAutoUpdate:   "false",
		EnvCheckAppUpdate: "false",
	} {
		if got, ok := envValue(cmd.Env, key); !ok || got != want {
			t.Errorf("%s = %q (present=%v), want %q", key, got, ok, want)
		}
	}
	if _, ok := envValue(cmd.Env, EnvAuthToken); ok {
		t.Errorf("token must not be set for Basic auth")
	}
	if _, ok := envValue(cmd.Env, EnvInsecureSkipTLS); ok {
		t.Errorf("insecure flag must be absent by default")
	}
}

func TestBuildCommandBearerAndFlags(t *testing.T) {
	r := NewCLIRunner(CLIOptions{InsecureSkipTLS: true, UseHTTP: true, DBAutoUpdate: true})
	cmd, err := r.BuildCommand(basicReq("Bearer tok.en"))
	if err != nil {
		t.Fatal(err)
	}
	for key, want := range map[string]string{
		EnvAuthToken:       "tok.en",
		EnvInsecureSkipTLS: "true",
		EnvInsecureHTTP:    "true",
		EnvDBAutoUpdate:    "true",
	} {
		if got, ok := envValue(cmd.Env, key); !ok || got != want {
			t.Errorf("%s = %q (present=%v), want %q", key, got, ok, want)
		}
	}
	if _, ok := envValue(cmd.Env, EnvAuthUsername); ok {
		t.Errorf("username must not be set for Bearer auth")
	}
}

func TestBuildCommandAnonymousAndBadScheme(t *testing.T) {
	r := NewCLIRunner(CLIOptions{})
	cmd, err := r.BuildCommand(basicReq(""))
	if err != nil {
		t.Fatalf("anonymous must be allowed: %v", err)
	}
	if _, ok := envValue(cmd.Env, EnvAuthUsername); ok {
		t.Errorf("no credentials expected")
	}
	if _, err := r.BuildCommand(basicReq("Digest abc")); err == nil {
		t.Fatal("unknown auth scheme must be rejected")
	}
	if _, err := r.BuildCommand(basicReq("Basic %%%notbase64")); err == nil {
		t.Fatal("invalid base64 must be rejected")
	}
	if _, err := r.BuildCommand(basicReq("Basic " + base64.StdEncoding.EncodeToString([]byte("nocolon")))); err == nil {
		t.Fatal("Basic credential without colon must be rejected")
	}
}

func TestScanParsesDocument(t *testing.T) {
	raw, err := os.ReadFile("testdata/grype-sample.json")
	if err != nil {
		t.Fatal(err)
	}
	fe := &fakeExec{stdout: raw}
	r := NewCLIRunner(CLIOptions{Path: "/opt/grype"})
	r.Exec = fe
	doc, err := r.Scan(context.Background(), basicReq(""))
	if err != nil {
		t.Fatal(err)
	}
	if len(doc.Matches) != 4 || doc.Descriptor.Version != "0.112.0" {
		t.Fatalf("document not parsed: %d matches, version %q", len(doc.Matches), doc.Descriptor.Version)
	}
	if fe.gotName != "/opt/grype" || fe.calls != 1 {
		t.Fatalf("binary path not used: %q calls=%d", fe.gotName, fe.calls)
	}
}

func TestScanErrors(t *testing.T) {
	r := NewCLIRunner(CLIOptions{})
	r.Exec = &fakeExec{err: errors.New("exit status 1: db is corrupt")}
	if _, err := r.Scan(context.Background(), basicReq("")); err == nil || !strings.Contains(err.Error(), "db is corrupt") {
		t.Fatalf("exec error must be wrapped with stderr, got %v", err)
	}
	r.Exec = &fakeExec{stdout: []byte("this is not json")}
	if _, err := r.Scan(context.Background(), basicReq("")); err == nil {
		t.Fatal("non-JSON output must be an error")
	}
	r.Exec = &fakeExec{stdout: []byte("{}")}
	if _, err := r.Scan(context.Background(), basicReq("Digest x")); err == nil {
		t.Fatal("BuildCommand errors must surface from Scan")
	}
}

func TestScanTimeout(t *testing.T) {
	r := NewCLIRunner(CLIOptions{Timeout: 50 * time.Millisecond})
	r.Exec = &fakeExec{stdout: []byte("{}"), delay: 2 * time.Second}
	start := time.Now()
	_, err := r.Scan(context.Background(), basicReq(""))
	if err == nil || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("want DeadlineExceeded, got %v", err)
	}
	if time.Since(start) > time.Second {
		t.Fatal("timeout not enforced")
	}
}

func TestVersion(t *testing.T) {
	r := NewCLIRunner(CLIOptions{})
	fe := &fakeExec{stdout: []byte(`{"application":"grype","version":"0.112.0","gitCommit":"abc","supportedDbSchema":6,"db":{"built":"2026-09-06T01:31:12Z"}}`)}
	r.Exec = fe
	v, built, err := r.Version(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if v != "0.112.0" {
		t.Errorf("version = %q", v)
	}
	if !built.Equal(time.Date(2026, 9, 6, 1, 31, 12, 0, time.UTC)) {
		t.Errorf("db built = %v", built)
	}
	if strings.Join(fe.gotArgs, " ") != "version -o json" {
		t.Errorf("args = %v", fe.gotArgs)
	}
	// missing db section is not an error, just a zero time
	r.Exec = &fakeExec{stdout: []byte(`{"version":"0.113.0"}`)}
	v, built, err = r.Version(context.Background())
	if err != nil || v != "0.113.0" || !built.IsZero() {
		t.Errorf("got %q %v %v", v, built, err)
	}
}

func TestOSExecerRealProcess(t *testing.T) {
	out, err := (OSExecer{}).Run(context.Background(), "sh", []string{"-c", "printf hello; echo $ADAPTER_TEST_ENV"}, []string{"ADAPTER_TEST_ENV=world"})
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(string(out)) != "helloworld" {
		t.Fatalf("stdout = %q", out)
	}
	_, err = (OSExecer{}).Run(context.Background(), "sh", []string{"-c", "echo boom >&2; exit 3"}, nil)
	if err == nil || !strings.Contains(err.Error(), "boom") {
		t.Fatalf("stderr must be part of the error, got %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if _, err := (OSExecer{}).Run(ctx, "sleep", []string{"5"}, nil); err == nil {
		t.Fatal("cancelled context must abort the process")
	}
}

func TestDBBuilt(t *testing.T) {
	f := &fakeExec{stdout: []byte(`{"built":"2026-12-04T06:21:49Z","valid":true}`)}
	r := NewCLIRunner(CLIOptions{})
	r.Exec = f
	got, err := r.DBBuilt(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !got.Equal(time.Date(2026, 12, 4, 6, 21, 49, 0, time.UTC)) {
		t.Fatalf("built = %v", got)
	}
	if strings.Join(f.gotArgs, " ") != "db status -o json" {
		t.Fatalf("args = %v", f.gotArgs)
	}

	f.stdout = []byte(`{"built":"","valid":false}`)
	if _, err := r.DBBuilt(context.Background()); err == nil {
		t.Fatal("missing DB must be an error")
	}

	f.stdout = []byte(`{"built":"2026-12-04T06:21:49Z","valid":false}`)
	if _, err := r.DBBuilt(context.Background()); err == nil {
		t.Fatal("installed but invalid DB must be an error")
	}
}

// recordExec records every call and answers per binary name.
type recordExec struct {
	calls   []recordedCall
	grypeOK []byte
	// onRun lets a test inspect the world during a call (e.g. the temp file).
	onRun func(name string, args []string)
}

type recordedCall struct {
	name string
	args []string
	env  []string
}

func (f *recordExec) Run(ctx context.Context, name string, args []string, env []string) ([]byte, error) {
	f.calls = append(f.calls, recordedCall{name, args, env})
	if f.onRun != nil {
		f.onRun(name, args)
	}
	if name == "syft" {
		return nil, nil
	}
	return f.grypeOK, nil
}

func TestBuildSyftCommandBasicAuth(t *testing.T) {
	r := NewCLIRunner(CLIOptions{SyftIncludeOwned: true, InsecureSkipTLS: true, UseHTTP: true})
	cred := base64.StdEncoding.EncodeToString([]byte("robot$scanner:s3cr3t"))
	cmd, err := r.BuildSyftCommand(basicReq("Basic "+cred), "/tmp/x.json")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(cmd.Args, " ") != "registry:harbor.example:8443/lib/app@sha256:0000 -o syft-json=/tmp/x.json" {
		t.Fatalf("args = %v", cmd.Args)
	}
	for key, want := range map[string]string{
		"SYFT_REGISTRY_AUTH_AUTHORITY":                     "harbor.example:8443",
		"SYFT_REGISTRY_AUTH_USERNAME":                      "robot$scanner",
		"SYFT_REGISTRY_AUTH_PASSWORD":                      "s3cr3t",
		"SYFT_REGISTRY_INSECURE_SKIP_TLS_VERIFY":           "true",
		"SYFT_REGISTRY_INSECURE_USE_HTTP":                  "true",
		"SYFT_PACKAGE_EXCLUDE_BINARY_OVERLAP_BY_OWNERSHIP": "false",
		"SYFT_CHECK_FOR_APP_UPDATE":                        "false",
	} {
		if got, ok := envValue(cmd.Env, key); !ok || got != want {
			t.Errorf("%s = %q (present=%v), want %q", key, got, ok, want)
		}
	}
	for _, a := range cmd.Args {
		if strings.Contains(a, "s3cr3t") || strings.Contains(a, cred) {
			t.Fatalf("credential leaked into argv: %v", cmd.Args)
		}
	}
}

func TestBuildSyftCommandBearerAndErrors(t *testing.T) {
	r := NewCLIRunner(CLIOptions{})
	cmd, err := r.BuildSyftCommand(basicReq("Bearer tok.en"), "/tmp/x.json")
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := envValue(cmd.Env, "SYFT_REGISTRY_AUTH_TOKEN"); got != "tok.en" {
		t.Errorf("token = %q", got)
	}
	if _, ok := envValue(cmd.Env, "SYFT_REGISTRY_AUTH_USERNAME"); ok {
		t.Error("username must be absent for Bearer")
	}
	if _, ok := envValue(cmd.Env, "SYFT_REGISTRY_INSECURE_USE_HTTP"); ok {
		t.Error("http flag must be absent by default")
	}
	if _, err := r.BuildSyftCommand(basicReq("Digest abc"), "/tmp/x.json"); err == nil {
		t.Fatal("unknown scheme must be rejected")
	}
}

func TestBuildSBOMCommandHasNoRegistryCredentials(t *testing.T) {
	r := NewCLIRunner(CLIOptions{})
	cmd := r.BuildSBOMCommand("/tmp/x.json")
	if strings.Join(cmd.Args, " ") != "sbom:/tmp/x.json -o json" {
		t.Fatalf("args = %v", cmd.Args)
	}
	if got, _ := envValue(cmd.Env, EnvDBAutoUpdate); got != "false" {
		t.Errorf("db auto update = %q", got)
	}
	for _, e := range cmd.Env {
		if strings.Contains(e, "REGISTRY") {
			t.Errorf("unexpected registry env %q", e)
		}
	}
}

func TestScanDefaultModeDoesNotRunSyft(t *testing.T) {
	fe := &recordExec{grypeOK: []byte("{}")}
	r := NewCLIRunner(CLIOptions{})
	r.Exec = fe
	if _, err := r.Scan(context.Background(), basicReq("")); err != nil {
		t.Fatal(err)
	}
	if len(fe.calls) != 1 || fe.calls[0].name != "grype" || fe.calls[0].args[0] != "registry:harbor.example:8443/lib/app@sha256:0000" {
		t.Fatalf("calls = %+v", fe.calls)
	}
}

func TestScanSyftPipelineAndCleanup(t *testing.T) {
	var sbomPath string
	var mode os.FileMode
	fe := &recordExec{grypeOK: []byte("{}")}
	fe.onRun = func(name string, args []string) {
		if name == "syft" {
			sbomPath = strings.TrimPrefix(args[2], "syft-json=")
			st, err := os.Stat(sbomPath)
			if err != nil {
				t.Errorf("temp file must exist during syft: %v", err)
				return
			}
			mode = st.Mode().Perm()
		}
	}
	r := NewCLIRunner(CLIOptions{SyftIncludeOwned: true})
	r.Exec = fe
	if _, err := r.Scan(context.Background(), basicReq("Bearer tok")); err != nil {
		t.Fatal(err)
	}
	if len(fe.calls) != 2 || fe.calls[0].name != "syft" || fe.calls[1].name != "grype" {
		t.Fatalf("want syft then grype, got %+v", fe.calls)
	}
	if fe.calls[1].args[0] != "sbom:"+sbomPath {
		t.Fatalf("grype must read the syft SBOM: %v", fe.calls[1].args)
	}
	if mode != 0o600 {
		t.Errorf("temp file mode = %v, want 0600", mode)
	}
	if _, err := os.Stat(sbomPath); !os.IsNotExist(err) {
		t.Errorf("temp file must be removed, stat err = %v", err)
	}
}

func TestScanSyftFailureCleansUpAndSkipsGrype(t *testing.T) {
	var sbomPath string
	fe := &failSyftExec{}
	fe.path = &sbomPath
	r := NewCLIRunner(CLIOptions{SyftIncludeOwned: true})
	r.Exec = fe
	_, err := r.Scan(context.Background(), basicReq(""))
	if err == nil || !strings.Contains(err.Error(), "syft boom") {
		t.Fatalf("want syft error, got %v", err)
	}
	if fe.grypeCalls != 0 {
		t.Error("grype must not run after a syft failure")
	}
	if _, err := os.Stat(sbomPath); !os.IsNotExist(err) {
		t.Errorf("temp file must be removed, stat err = %v", err)
	}
}

type failSyftExec struct {
	path       *string
	grypeCalls int
}

func (f *failSyftExec) Run(ctx context.Context, name string, args []string, env []string) ([]byte, error) {
	if name == "syft" {
		*f.path = strings.TrimPrefix(args[2], "syft-json=")
		return nil, errors.New("syft boom")
	}
	f.grypeCalls++
	return []byte("{}"), nil
}

// deadlineExec records each call's context deadline; syft can be made to
// block until its context ends.
type deadlineExec struct {
	deadlines  map[string]time.Time
	path       string
	blockSyft  bool
	grypeCalls int
}

func (f *deadlineExec) Run(ctx context.Context, name string, args []string, env []string) ([]byte, error) {
	d, _ := ctx.Deadline()
	f.deadlines[name] = d
	if name == "syft" {
		f.path = strings.TrimPrefix(args[2], "syft-json=")
		if f.blockSyft {
			<-ctx.Done()
			return nil, ctx.Err()
		}
		return nil, nil
	}
	f.grypeCalls++
	return []byte("{}"), nil
}

func TestScanSyftPipelineSharesOneDeadline(t *testing.T) {
	fe := &deadlineExec{deadlines: map[string]time.Time{}}
	r := NewCLIRunner(CLIOptions{SyftIncludeOwned: true, Timeout: time.Minute})
	r.Exec = fe
	if _, err := r.Scan(context.Background(), basicReq("")); err != nil {
		t.Fatal(err)
	}
	s, g := fe.deadlines["syft"], fe.deadlines["grype"]
	if s.IsZero() || !s.Equal(g) {
		t.Fatalf("syft deadline %v, grype deadline %v: grype must keep the pipeline's deadline", s, g)
	}
}

func TestScanSyftTimeoutSkipsGrypeAndCleansUp(t *testing.T) {
	fe := &deadlineExec{deadlines: map[string]time.Time{}, blockSyft: true}
	r := NewCLIRunner(CLIOptions{SyftIncludeOwned: true, Timeout: 50 * time.Millisecond})
	r.Exec = fe
	_, err := r.Scan(context.Background(), basicReq(""))
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("want deadline exceeded, got %v", err)
	}
	if fe.grypeCalls != 0 {
		t.Error("grype must not run after a syft timeout")
	}
	if _, err := os.Stat(fe.path); !os.IsNotExist(err) {
		t.Errorf("temp file must be removed, stat err = %v", err)
	}
}
