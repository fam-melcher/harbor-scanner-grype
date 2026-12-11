package grype

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"github.com/TechPrototyper/harbor-scanner-grype/pkg/harbor"
)

// Execer runs an external command. Abstracted so tests can fake the
// Grype binary. Implementations must honour ctx cancellation and return
// stdout; on non-zero exit they return stderr inside the error and still
// return whatever the process wrote to stdout, because `grype db status`
// reports a missing or invalid database as JSON on stdout together with
// exit code 1.
type Execer interface {
	Run(ctx context.Context, name string, args []string, env []string) (stdout []byte, err error)
}

// OSExecer runs real processes via os/exec.
type OSExecer struct{}

// Run executes name with args, environment = os.Environ() + env.
func (OSExecer) Run(ctx context.Context, name string, args []string, env []string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Env = append(os.Environ(), env...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return stdout.Bytes(), fmt.Errorf("run %s: %w: stderr: %s", name, err, strings.TrimSpace(stderr.String()))
	}
	return stdout.Bytes(), nil
}

// Runner scans an artifact and returns Grype's Document.
type Runner interface {
	Scan(ctx context.Context, req harbor.ScanRequest) (*Document, error)
	// Version returns the Grype version. Used for /metadata. The
	// vulnerability DB build time is not part of it; see CLIRunner.DBBuilt.
	Version(ctx context.Context) (version string, err error)
}

// CLIOptions configure the CLI runner.
type CLIOptions struct {
	Path            string        // grype binary, default "grype"
	Timeout         time.Duration // per scan, default 5m
	InsecureSkipTLS bool          // GRYPE_REGISTRY_INSECURE_SKIP_TLS_VERIFY
	UseHTTP         bool          // GRYPE_REGISTRY_INSECURE_USE_HTTP
	DBAutoUpdate    bool          // GRYPE_DB_AUTO_UPDATE (default false: DB is refreshed by the container/cron, not per scan)
	InfoTimeout     time.Duration // per `grype db status` call, default 10s
}

// CLIRunner shells out to the grype binary.
type CLIRunner struct {
	Opts CLIOptions
	Exec Execer
}

// NewCLIRunner applies defaults (Path "grype", Timeout 5m, InfoTimeout 10s,
// OSExecer).
func NewCLIRunner(opts CLIOptions) *CLIRunner {
	if opts.Path == "" {
		opts.Path = "grype"
	}
	if opts.Timeout <= 0 {
		opts.Timeout = 5 * time.Minute
	}
	if opts.InfoTimeout <= 0 {
		opts.InfoTimeout = 10 * time.Second
	}
	return &CLIRunner{Opts: opts, Exec: OSExecer{}}
}

// Command is what BuildCommand produces: the argv and the extra
// environment for one scan.
type Command struct {
	Args []string
	Env  []string
}

// Environment variable names understood by grype.
const (
	EnvAuthAuthority   = "GRYPE_REGISTRY_AUTH_AUTHORITY"
	EnvAuthUsername    = "GRYPE_REGISTRY_AUTH_USERNAME"
	EnvAuthPassword    = "GRYPE_REGISTRY_AUTH_PASSWORD"
	EnvAuthToken       = "GRYPE_REGISTRY_AUTH_TOKEN"
	EnvInsecureSkipTLS = "GRYPE_REGISTRY_INSECURE_SKIP_TLS_VERIFY"
	EnvInsecureHTTP    = "GRYPE_REGISTRY_INSECURE_USE_HTTP"
	EnvDBAutoUpdate    = "GRYPE_DB_AUTO_UPDATE"
	EnvCheckAppUpdate  = "GRYPE_CHECK_FOR_APP_UPDATE"
)

// registryParts returns the registry host (scheme and path stripped) and
// the full image ref "<host>/<repository>@<digest>" for a scan request.
func registryParts(req harbor.ScanRequest) (host, ref string, err error) {
	u, err := url.Parse(req.Registry.URL)
	if err != nil || u.Host == "" {
		return "", "", errors.New("scan request: registry URL must contain a host")
	}
	if req.Artifact.Repository == "" {
		return "", "", errors.New("scan request: artifact repository is required")
	}
	if req.Artifact.Digest == "" {
		return "", "", errors.New("scan request: artifact digest is required")
	}
	host = u.Host
	ref = host + "/" + req.Artifact.Repository + "@" + req.Artifact.Digest
	return host, ref, nil
}

// ImageRef builds "<host>/<repository>@<digest>" from a request. The
// registry URL's scheme is stripped; a trailing slash is ignored.
func ImageRef(req harbor.ScanRequest) (string, error) {
	_, ref, err := registryParts(req)
	return ref, err
}

// BuildCommand turns a scan request into grype argv + env:
//
//	args: registry:<ImageRef> -o json
//	env:  GRYPE_REGISTRY_AUTH_AUTHORITY=<host>
//	      Basic <b64(user:pass)> -> GRYPE_REGISTRY_AUTH_USERNAME/PASSWORD
//	      Bearer <token>         -> GRYPE_REGISTRY_AUTH_TOKEN
//	      GRYPE_DB_AUTO_UPDATE=<true|false>, GRYPE_CHECK_FOR_APP_UPDATE=false
//	      GRYPE_REGISTRY_INSECURE_SKIP_TLS_VERIFY=true if InsecureSkipTLS
//	      GRYPE_REGISTRY_INSECURE_USE_HTTP=true if UseHTTP
//
// An empty Authorization is allowed (anonymous pull). Any other scheme
// is an error.
func (r *CLIRunner) BuildCommand(req harbor.ScanRequest) (Command, error) {
	host, ref, err := registryParts(req)
	if err != nil {
		return Command{}, err
	}
	cmd := Command{Args: []string{"registry:" + ref, "-o", "json"}}
	env := []string{
		EnvAuthAuthority + "=" + host,
		EnvDBAutoUpdate + "=" + strconv.FormatBool(r.Opts.DBAutoUpdate),
		EnvCheckAppUpdate + "=false",
	}
	switch scheme, credential := splitAuth(req.Registry.Authorization); strings.ToLower(scheme) {
	case "": // anonymous pull, no credential env
	case "basic":
		userPass, err := base64.StdEncoding.DecodeString(credential)
		if err != nil {
			return Command{}, fmt.Errorf("scan request: invalid Basic credential: %w", err)
		}
		user, pass, ok := strings.Cut(string(userPass), ":")
		if !ok {
			return Command{}, errors.New("scan request: Basic credential must be <user>:<password>")
		}
		env = append(env, EnvAuthUsername+"="+user, EnvAuthPassword+"="+pass)
	case "bearer":
		env = append(env, EnvAuthToken+"="+credential)
	default:
		return Command{}, fmt.Errorf("scan request: unsupported authorization scheme %q", scheme)
	}
	if r.Opts.InsecureSkipTLS {
		env = append(env, EnvInsecureSkipTLS+"=true")
	}
	if r.Opts.UseHTTP {
		env = append(env, EnvInsecureHTTP+"=true")
	}
	cmd.Env = env
	return cmd, nil
}

// splitAuth splits an HTTP Authorization header value into its scheme and
// credential ("Basic abc" -> "Basic", "abc"); an empty value yields "".
func splitAuth(auth string) (scheme, credential string) {
	if i := strings.IndexByte(auth, ' '); i >= 0 {
		return auth[:i], auth[i+1:]
	}
	return auth, ""
}

// Scan runs grype with a timeout (Opts.Timeout) and parses the JSON.
func (r *CLIRunner) Scan(ctx context.Context, req harbor.ScanRequest) (*Document, error) {
	cmd, err := r.BuildCommand(req)
	if err != nil {
		return nil, err
	}
	scanCtx := ctx
	if r.Opts.Timeout > 0 {
		var cancel context.CancelFunc
		scanCtx, cancel = context.WithTimeout(ctx, r.Opts.Timeout)
		defer cancel()
	}
	out, err := r.Exec.Run(scanCtx, r.Opts.Path, cmd.Args, cmd.Env)
	if err != nil {
		return nil, fmt.Errorf("grype scan: %w", err)
	}
	var doc Document
	if err := json.Unmarshal(out, &doc); err != nil {
		return nil, fmt.Errorf("grype scan: decode output: %w", err)
	}
	return &doc, nil
}

// dbStatusOutput is the subset of `grype db status -o json` we consume.
// Grype exits with code 1 and still prints this document on stdout when the
// database is missing or invalid ({"valid": false, "error": "...", ...}).
type dbStatusOutput struct {
	Built string `json:"built"`
	Valid bool   `json:"valid"`
	Error string `json:"error"`
}

// DBBuilt runs `grype db status -o json` under Opts.InfoTimeout and returns
// the build time of the installed vulnerability DB. `grype version -o json`
// has never contained it, so this is the only source. It fails if no valid
// DB is installed, if the command cannot run or times out, or if its output
// cannot be read. The error carries Grype's own reason (the "error" field of
// the JSON) and its stderr where there are any.
func (r *CLIRunner) DBBuilt(ctx context.Context) (time.Time, error) {
	dctx, cancel := context.WithTimeout(ctx, r.Opts.InfoTimeout)
	defer cancel()
	out, runErr := r.Exec.Run(dctx, r.Opts.Path, []string{"db", "status", "-o", "json"}, []string{EnvCheckAppUpdate + "=false"})
	var st dbStatusOutput
	if err := json.Unmarshal(out, &st); err != nil {
		if runErr != nil {
			return time.Time{}, fmt.Errorf("grype db status: %w", runErr)
		}
		return time.Time{}, fmt.Errorf("grype db status: decode output: %w", err)
	}
	if !st.Valid {
		reason := st.Error
		if reason == "" {
			reason = "no valid database installed"
		}
		if runErr != nil {
			return time.Time{}, fmt.Errorf("grype db status: %s: %w", reason, runErr)
		}
		return time.Time{}, fmt.Errorf("grype db status: %s", reason)
	}
	built, err := time.Parse(time.RFC3339, st.Built)
	if err != nil {
		return time.Time{}, fmt.Errorf("grype db status: unusable build time %q", st.Built)
	}
	return built, nil
}

// versionOutput is the subset of `grype version -o json` we consume.
type versionOutput struct {
	Version string `json:"version"`
}

// Version runs `grype version -o json` and returns the Grype version.
func (r *CLIRunner) Version(ctx context.Context) (string, error) {
	out, err := r.Exec.Run(ctx, r.Opts.Path, []string{"version", "-o", "json"}, nil)
	if err != nil {
		return "", fmt.Errorf("grype version: %w", err)
	}
	var vo versionOutput
	if err := json.Unmarshal(out, &vo); err != nil {
		return "", fmt.Errorf("grype version: decode output: %w", err)
	}
	return vo.Version, nil
}
