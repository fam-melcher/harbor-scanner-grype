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
// stdout; on non-zero exit they return stderr inside the error.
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
		return nil, fmt.Errorf("run %s: %w: stderr: %s", name, err, stderr.String())
	}
	return stdout.Bytes(), nil
}

// Runner scans an artifact and returns Grype's Document.
type Runner interface {
	Scan(ctx context.Context, req harbor.ScanRequest) (*Document, error)
	// SBOM catalogs the artifact once with Syft and returns the SBOM JSON
	// for each requested media type (harbor.MediaTypeSPDX,
	// harbor.MediaTypeCycloneDX), keyed by media type.
	SBOM(ctx context.Context, req harbor.ScanRequest, mediaTypes []string) (map[string][]byte, error)
	// Version returns the Grype version and vulnerability DB build time
	// (both may be empty if unknown). Used for /metadata.
	Version(ctx context.Context) (version string, dbBuilt time.Time, err error)
}

// CLIOptions configure the CLI runner.
type CLIOptions struct {
	Path            string        // grype binary, default "grype"
	Timeout         time.Duration // per scan, default 5m
	InsecureSkipTLS bool          // GRYPE_REGISTRY_INSECURE_SKIP_TLS_VERIFY
	UseHTTP         bool          // GRYPE_REGISTRY_INSECURE_USE_HTTP
	DBAutoUpdate    bool          // GRYPE_DB_AUTO_UPDATE (default false: the adapter refreshes the DB on an interval, not per scan)

	// SyftIncludeOwned catalogs the image with Syft first, keeping binaries
	// whose files are owned by an OS package, and scans the resulting SBOM.
	SyftIncludeOwned bool
	SyftPath         string // syft binary, default "syft"
}

// CLIRunner shells out to the grype binary.
type CLIRunner struct {
	Opts CLIOptions
	Exec Execer
}

// NewCLIRunner applies defaults (Path "grype", Timeout 5m, OSExecer).
func NewCLIRunner(opts CLIOptions) *CLIRunner {
	if opts.Path == "" {
		opts.Path = "grype"
	}
	if opts.SyftPath == "" {
		opts.SyftPath = "syft"
	}
	if opts.Timeout <= 0 {
		opts.Timeout = 5 * time.Minute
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

// Environment variable names understood by syft (cmd/syft/internal/options
// registry.go and the SYFT_ prefix mapping of config keys).
const (
	EnvSyftAuthAuthority   = "SYFT_REGISTRY_AUTH_AUTHORITY"
	EnvSyftAuthUsername    = "SYFT_REGISTRY_AUTH_USERNAME"
	EnvSyftAuthPassword    = "SYFT_REGISTRY_AUTH_PASSWORD"
	EnvSyftAuthToken       = "SYFT_REGISTRY_AUTH_TOKEN"
	EnvSyftInsecureSkipTLS = "SYFT_REGISTRY_INSECURE_SKIP_TLS_VERIFY"
	EnvSyftInsecureHTTP    = "SYFT_REGISTRY_INSECURE_USE_HTTP"
	EnvSyftCheckAppUpdate  = "SYFT_CHECK_FOR_APP_UPDATE"
	EnvSyftExcludeOverlap  = "SYFT_PACKAGE_EXCLUDE_BINARY_OVERLAP_BY_OWNERSHIP"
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
	reg, err := r.registryEnv(req, host, regEnvNames{
		authority: EnvAuthAuthority, username: EnvAuthUsername, password: EnvAuthPassword,
		token: EnvAuthToken, skipTLS: EnvInsecureSkipTLS, http: EnvInsecureHTTP,
	})
	if err != nil {
		return Command{}, err
	}
	env := append(r.grypeBaseEnv(), reg...)
	return Command{Args: []string{"registry:" + ref, "-o", "json"}, Env: env}, nil
}

// grypeBaseEnv is the registry-independent grype environment.
func (r *CLIRunner) grypeBaseEnv() []string {
	return []string{
		EnvDBAutoUpdate + "=" + strconv.FormatBool(r.Opts.DBAutoUpdate),
		EnvCheckAppUpdate + "=false",
	}
}

// BuildSBOMCommand is the grype call for a Syft SBOM file: no registry
// access, so no credentials in its environment.
func (r *CLIRunner) BuildSBOMCommand(sbomPath string) Command {
	return Command{Args: []string{"sbom:" + sbomPath, "-o", "json"}, Env: r.grypeBaseEnv()}
}

// BuildSyftCommand turns a scan request into the syft call that writes a
// syft-json SBOM to sbomPath. Registry credentials and TLS options are
// translated to Syft's SYFT_REGISTRY_* names and passed only via env.
func (r *CLIRunner) BuildSyftCommand(req harbor.ScanRequest, sbomPath string) (Command, error) {
	cmd, err := r.syftCommand(req, "syft-json", sbomPath)
	if err != nil {
		return Command{}, err
	}
	// The vulnerability path always keeps owned binaries (it is only used
	// when SyftIncludeOwned is on).
	cmd.Env = append(cmd.Env, EnvSyftExcludeOverlap+"=false")
	return cmd, nil
}

// syftFormats maps SBOM media types to Syft output formats.
var syftFormats = map[string]string{
	harbor.MediaTypeSPDX:      "spdx-json",
	harbor.MediaTypeCycloneDX: "cyclonedx-json",
}

// BuildSyftSBOMCommand is the syft call that writes the SBOM for a media
// type (SPDX or CycloneDX JSON) to outPath. Owned binaries are kept only
// with SyftIncludeOwned, consistent with the vulnerability path.
func (r *CLIRunner) BuildSyftSBOMCommand(req harbor.ScanRequest, outputs []SBOMOutput) (Command, error) {
	if len(outputs) == 0 {
		return Command{}, errors.New("no SBOM output requested")
	}
	format, ok := syftFormats[outputs[0].MediaType]
	if !ok {
		return Command{}, fmt.Errorf("unsupported SBOM media type %q", outputs[0].MediaType)
	}
	cmd, err := r.syftCommand(req, format, outputs[0].Path)
	if err != nil {
		return Command{}, err
	}
	// One catalog, every format: syft writes one file per -o.
	for _, o := range outputs[1:] {
		f, ok := syftFormats[o.MediaType]
		if !ok {
			return Command{}, fmt.Errorf("unsupported SBOM media type %q", o.MediaType)
		}
		cmd.Args = append(cmd.Args, "-o", f+"="+o.Path)
	}
	if r.Opts.SyftIncludeOwned {
		cmd.Env = append(cmd.Env, EnvSyftExcludeOverlap+"=false")
	}
	return cmd, nil
}

func (r *CLIRunner) syftCommand(req harbor.ScanRequest, format, outPath string) (Command, error) {
	host, ref, err := registryParts(req)
	if err != nil {
		return Command{}, err
	}
	reg, err := r.registryEnv(req, host, regEnvNames{
		authority: EnvSyftAuthAuthority, username: EnvSyftAuthUsername, password: EnvSyftAuthPassword,
		token: EnvSyftAuthToken, skipTLS: EnvSyftInsecureSkipTLS, http: EnvSyftInsecureHTTP,
	})
	if err != nil {
		return Command{}, err
	}
	env := append([]string{EnvSyftCheckAppUpdate + "=false"}, reg...)
	return Command{Args: []string{"registry:" + ref, "-o", format + "=" + outPath}, Env: env}, nil
}

// SBOM runs syft for one SBOM media type under the runner timeout. The
// output goes through a 0600 temp file that is always removed.
func (r *CLIRunner) SBOM(ctx context.Context, req harbor.ScanRequest, mediaTypes []string) (map[string][]byte, error) {
	outputs := make([]SBOMOutput, 0, len(mediaTypes))
	for _, mt := range mediaTypes {
		f, err := os.CreateTemp("", "harbor-sbom-*.json") // 0600
		if err != nil {
			return nil, fmt.Errorf("sbom: temp file: %w", err)
		}
		_ = f.Close()
		defer os.Remove(f.Name())
		outputs = append(outputs, SBOMOutput{MediaType: mt, Path: f.Name()})
	}
	cmd, err := r.BuildSyftSBOMCommand(req, outputs)
	if err != nil {
		return nil, err
	}
	runCtx := ctx
	if r.Opts.Timeout > 0 {
		var cancel context.CancelFunc
		runCtx, cancel = context.WithTimeout(ctx, r.Opts.Timeout)
		defer cancel()
	}
	if _, err := r.Exec.Run(runCtx, r.Opts.SyftPath, cmd.Args, cmd.Env); err != nil {
		return nil, fmt.Errorf("syft sbom: %w", err)
	}
	out := make(map[string][]byte, len(outputs))
	for _, o := range outputs {
		data, err := os.ReadFile(o.Path)
		if err != nil {
			return nil, fmt.Errorf("syft sbom: read output: %w", err)
		}
		// Harbor stores the "sbom" field as a JSON object; Unmarshal
		// accepts "null" into a map without error, so check for nil too.
		var obj map[string]json.RawMessage
		if err := json.Unmarshal(data, &obj); err != nil {
			return nil, fmt.Errorf("syft sbom: %s output is not a JSON object: %w", o.MediaType, err)
		}
		if obj == nil {
			return nil, fmt.Errorf("syft sbom: %s output is not a JSON object", o.MediaType)
		}
		out[o.MediaType] = data
	}
	return out, nil
}

// SBOMOutput is one SBOM format Syft writes and the file it goes to.
type SBOMOutput struct {
	MediaType string
	Path      string
}

// regEnvNames names the registry env variables of one tool.
type regEnvNames struct{ authority, username, password, token, skipTLS, http string }

// registryEnv translates the request's authorization and the TLS/HTTP
// options into env entries using the given names. An empty Authorization is
// allowed (anonymous pull). Any other scheme is an error.
func (r *CLIRunner) registryEnv(req harbor.ScanRequest, host string, n regEnvNames) ([]string, error) {
	env := []string{n.authority + "=" + host}
	switch scheme, credential := splitAuth(req.Registry.Authorization); strings.ToLower(scheme) {
	case "": // anonymous pull, no credential env
	case "basic":
		userPass, err := base64.StdEncoding.DecodeString(credential)
		if err != nil {
			return nil, fmt.Errorf("scan request: invalid Basic credential: %w", err)
		}
		user, pass, ok := strings.Cut(string(userPass), ":")
		if !ok {
			return nil, errors.New("scan request: Basic credential must be <user>:<password>")
		}
		env = append(env, n.username+"="+user, n.password+"="+pass)
	case "bearer":
		env = append(env, n.token+"="+credential)
	default:
		return nil, fmt.Errorf("scan request: unsupported authorization scheme %q", scheme)
	}
	if r.Opts.InsecureSkipTLS {
		env = append(env, n.skipTLS+"=true")
	}
	if r.Opts.UseHTTP {
		env = append(env, n.http+"=true")
	}
	return env, nil
}

// splitAuth splits an HTTP Authorization header value into its scheme and
// credential ("Basic abc" -> "Basic", "abc"); an empty value yields "".
func splitAuth(auth string) (scheme, credential string) {
	if i := strings.IndexByte(auth, ' '); i >= 0 {
		return auth[:i], auth[i+1:]
	}
	return auth, ""
}

// Scan runs grype (after syft, if SyftIncludeOwned) under one timeout
// (Opts.Timeout) and parses the JSON.
func (r *CLIRunner) Scan(ctx context.Context, req harbor.ScanRequest) (*Document, error) {
	var cmd Command
	var syft Command
	var sbomPath string
	var err error
	if r.Opts.SyftIncludeOwned {
		var f *os.File
		f, err = os.CreateTemp("", "harbor-syft-*.json") // 0600
		if err != nil {
			return nil, fmt.Errorf("syft scan: temp file: %w", err)
		}
		sbomPath = f.Name()
		_ = f.Close()
		defer os.Remove(sbomPath)
		if syft, err = r.BuildSyftCommand(req, sbomPath); err != nil {
			return nil, err
		}
		cmd = r.BuildSBOMCommand(sbomPath)
	} else if cmd, err = r.BuildCommand(req); err != nil {
		return nil, err
	}
	scanCtx := ctx
	if r.Opts.Timeout > 0 {
		var cancel context.CancelFunc
		scanCtx, cancel = context.WithTimeout(ctx, r.Opts.Timeout)
		defer cancel()
	}
	if sbomPath != "" {
		if _, err := r.Exec.Run(scanCtx, r.Opts.SyftPath, syft.Args, syft.Env); err != nil {
			return nil, fmt.Errorf("syft catalog: %w", err)
		}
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
type dbStatusOutput struct {
	Built string `json:"built"`
	Valid bool   `json:"valid"`
}

// DBBuilt runs `grype db status -o json` and returns the build time of the
// installed vulnerability DB. Recent Grype releases no longer report the DB
// in `grype version -o json`, so this is the authoritative source. It fails
// if no valid DB is installed.
func (r *CLIRunner) DBBuilt(ctx context.Context) (time.Time, error) {
	out, err := r.Exec.Run(ctx, r.Opts.Path, []string{"db", "status", "-o", "json"}, []string{EnvCheckAppUpdate + "=false"})
	if err != nil {
		return time.Time{}, fmt.Errorf("grype db status: %w", err)
	}
	var st dbStatusOutput
	if err := json.Unmarshal(out, &st); err != nil {
		return time.Time{}, fmt.Errorf("grype db status: decode output: %w", err)
	}
	built, err := time.Parse(time.RFC3339, st.Built)
	if err != nil || !st.Valid {
		return time.Time{}, errors.New("grype db status: no valid database installed")
	}
	return built, nil
}

// UpdateDB runs `grype db update`, with the same binary and process
// environment as scans (so GRYPE_DB_CACHE_DIR applies).
func (r *CLIRunner) UpdateDB(ctx context.Context) error {
	if _, err := r.Exec.Run(ctx, r.Opts.Path, []string{"db", "update"}, []string{EnvCheckAppUpdate + "=false"}); err != nil {
		return fmt.Errorf("grype db update: %w", err)
	}
	return nil
}

// versionOutput is the subset of `grype version -o json` we consume.
type versionOutput struct {
	Version string `json:"version"`
	DB      struct {
		Built string `json:"built"`
	} `json:"db"`
}

// Version runs `grype version -o json` and returns version + DB built time.
func (r *CLIRunner) Version(ctx context.Context) (string, time.Time, error) {
	out, err := r.Exec.Run(ctx, r.Opts.Path, []string{"version", "-o", "json"}, nil)
	if err != nil {
		return "", time.Time{}, fmt.Errorf("grype version: %w", err)
	}
	var vo versionOutput
	if err := json.Unmarshal(out, &vo); err != nil {
		return "", time.Time{}, fmt.Errorf("grype version: decode output: %w", err)
	}
	built := time.Time{}
	if t, err := time.Parse(time.RFC3339, vo.DB.Built); err == nil {
		built = t
	}
	return vo.Version, built, nil
}
