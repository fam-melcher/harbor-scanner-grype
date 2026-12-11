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
	fe := &fakeExec{stdout: []byte(`{"application":"grype","version":"0.112.0","gitCommit":"abc","supportedDbSchema":6}`)}
	r.Exec = fe
	v, err := r.Version(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if v != "0.112.0" {
		t.Errorf("version = %q", v)
	}
	if strings.Join(fe.gotArgs, " ") != "version -o json" {
		t.Errorf("args = %v", fe.gotArgs)
	}
	r.Exec = &fakeExec{stdout: []byte("not json")}
	if _, err := r.Version(context.Background()); err == nil {
		t.Error("non-JSON output must be an error")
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
	out, err = (OSExecer{}).Run(context.Background(), "sh", []string{"-c", `printf '{"valid":false}'; exit 1`}, nil)
	if err == nil || string(out) != `{"valid":false}` {
		t.Fatalf("stdout must survive a non-zero exit, got %q, %v", out, err)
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

func TestDBBuiltReadsStatusJSONOnNonZeroExit(t *testing.T) {
	// Grype exits 1 but prints the reason as JSON on stdout.
	f := &fakeExec{
		stdout: []byte(`{"valid":false,"error":"database does not exist"}`),
		err:    errors.New("run grype: exit status 1: stderr: "),
	}
	r := NewCLIRunner(CLIOptions{})
	r.Exec = f
	_, err := r.DBBuilt(context.Background())
	if err == nil || !strings.Contains(err.Error(), "database does not exist") || !strings.Contains(err.Error(), "exit status 1") {
		t.Fatalf("error must carry Grype's reason and the exit error, got %v", err)
	}

	// No JSON at all: the exec error (with stderr) is what is reported.
	f.stdout = nil
	f.err = errors.New("run grype: exit status 2: stderr: db: permission denied")
	_, err = r.DBBuilt(context.Background())
	if err == nil || !strings.Contains(err.Error(), "permission denied") {
		t.Fatalf("stderr must reach the error, got %v", err)
	}

	// Garbage on stdout with a clean exit is a decode error.
	f.stdout, f.err = []byte("garbage"), nil
	if _, err = r.DBBuilt(context.Background()); err == nil || !strings.Contains(err.Error(), "decode") {
		t.Fatalf("want decode error, got %v", err)
	}
}

func TestDBBuiltIsBoundedByInfoTimeout(t *testing.T) {
	r := NewCLIRunner(CLIOptions{InfoTimeout: 40 * time.Millisecond, Timeout: time.Hour})
	r.Exec = &fakeExec{stdout: []byte(`{"valid":true,"built":"2026-12-04T06:21:49Z"}`), delay: 2 * time.Second}
	start := time.Now()
	_, err := r.DBBuilt(context.Background())
	if err == nil || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("want DeadlineExceeded, got %v", err)
	}
	if time.Since(start) > time.Second {
		t.Fatal("InfoTimeout not enforced")
	}
	if d := NewCLIRunner(CLIOptions{}).Opts.InfoTimeout; d != 10*time.Second {
		t.Fatalf("default InfoTimeout = %v, want 10s", d)
	}
}
