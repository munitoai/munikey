// Package source reads root credentials where the person keeps them: the macOS Keychain, Infisical, an environment
// variable or a file. A reference names one value, such as "keychain:munikey/github-app-key".
package source

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/munitoai/munikey/internal/config"
)

// The broker stores what it writes to the Keychain in base64, so a value never needs quoting.
const written = "munikey:b64:"

// Resolver reads and writes references.
type Resolver struct {
	Infisical *config.Infisical
	HTTP      *http.Client
	// Keychain runs the macOS security tool. Tests replace it.
	Keychain func(ctx context.Context, stdin string, args ...string) (string, error)

	mu       sync.Mutex
	token    string
	tokenEnd time.Time
}

func New(infisical *config.Infisical) *Resolver {
	return &Resolver{Infisical: infisical, HTTP: &http.Client{Timeout: 30 * time.Second}, Keychain: security}
}

// Ref is one parsed reference.
type Ref struct {
	Kind string
	Name string
	Path string
}

// Parse reads "keychain:service[/account]", "infisical:[/path/]NAME", "env:NAME" or "file:/path".
func Parse(ref string) (Ref, error) {
	kind, rest, ok := strings.Cut(ref, ":")
	if !ok || rest == "" {
		return Ref{}, fmt.Errorf("reference %q needs a kind: keychain:, infisical:, env: or file:", ref)
	}
	switch kind {
	case "keychain":
		service, account, _ := strings.Cut(rest, "/")
		if account == "" {
			account = "munikey"
		}
		return Ref{Kind: kind, Name: service, Path: account}, nil
	case "infisical":
		dir, name := "/", rest
		if i := strings.LastIndex(rest, "/"); i >= 0 {
			dir, name = rest[:i], rest[i+1:]
			if dir == "" {
				dir = "/"
			}
		}
		if name == "" {
			return Ref{}, fmt.Errorf("reference %q names no secret", ref)
		}
		return Ref{Kind: kind, Name: name, Path: dir}, nil
	case "env", "file":
		return Ref{Kind: kind, Name: rest}, nil
	}
	return Ref{}, fmt.Errorf("reference %q: unknown kind %q", ref, kind)
}

// Get returns the value of a reference.
func (r *Resolver) Get(ctx context.Context, ref string) (string, error) {
	parsed, err := Parse(ref)
	if err != nil {
		return "", err
	}
	switch parsed.Kind {
	case "keychain":
		value, err := r.keychainGet(ctx, parsed)
		if err != nil {
			return "", fmt.Errorf("%s: %w", ref, err)
		}
		return value, nil
	case "infisical":
		value, err := r.infisicalGet(ctx, parsed)
		if err != nil {
			return "", fmt.Errorf("%s: %w", ref, err)
		}
		return value, nil
	case "env":
		value, ok := os.LookupEnv(parsed.Name)
		if !ok {
			return "", fmt.Errorf("%s: the variable is not set", ref)
		}
		return value, nil
	default:
		data, err := os.ReadFile(expand(parsed.Name))
		if err != nil {
			return "", fmt.Errorf("%s: %w", ref, err)
		}
		return strings.TrimRight(string(data), "\n"), nil
	}
}

// Set stores a value. Only the Keychain and files can take one.
func (r *Resolver) Set(ctx context.Context, ref, value string) error {
	parsed, err := Parse(ref)
	if err != nil {
		return err
	}
	switch parsed.Kind {
	case "keychain":
		encoded := written + base64.StdEncoding.EncodeToString([]byte(value))
		// Interactive mode reads the command from standard input, so the value never shows in the list of processes.
		line := fmt.Sprintf("add-generic-password -U -s %q -a %q -l %q -w %q\n", parsed.Name, parsed.Path, "Munikey", encoded)
		if _, err := r.Keychain(ctx, line, "-i"); err != nil {
			return fmt.Errorf("%s: %w", ref, err)
		}
		return nil
	case "file":
		file := expand(parsed.Name)
		if err := os.MkdirAll(filepath.Dir(file), 0o700); err != nil {
			return err
		}
		return os.WriteFile(file, []byte(value), 0o600)
	}
	return fmt.Errorf("%s: Munikey can write only to keychain: and file: references", ref)
}

// Delete removes a value that Munikey stored. A value that is already gone is no error.
func (r *Resolver) Delete(ctx context.Context, ref string) error {
	parsed, err := Parse(ref)
	if err != nil {
		return err
	}
	switch parsed.Kind {
	case "keychain":
		if _, err := r.Keychain(ctx, "", "delete-generic-password", "-s", parsed.Name, "-a", parsed.Path); err != nil &&
			!strings.Contains(err.Error(), "could not be found") {
			return fmt.Errorf("%s: %w", ref, err)
		}
		return nil
	case "file":
		if err := os.Remove(expand(parsed.Name)); err != nil && !os.IsNotExist(err) {
			return err
		}
		return nil
	}
	return fmt.Errorf("%s: Munikey can delete only keychain: and file: references", ref)
}

func (r *Resolver) keychainGet(ctx context.Context, ref Ref) (string, error) {
	out, err := r.Keychain(ctx, "", "find-generic-password", "-s", ref.Name, "-a", ref.Path, "-w")
	if err != nil {
		return "", err
	}
	value := strings.TrimRight(out, "\n")
	if encoded, ok := strings.CutPrefix(value, written); ok {
		decoded, err := base64.StdEncoding.DecodeString(encoded)
		if err != nil {
			return "", fmt.Errorf("the stored value is damaged: %w", err)
		}
		return string(decoded), nil
	}
	return value, nil
}

func security(ctx context.Context, stdin string, args ...string) (string, error) {
	if runtime.GOOS != "darwin" {
		return "", errors.New("the macOS Keychain is not on this machine: use infisical:, env: or file:")
	}
	cmd := exec.CommandContext(ctx, "/usr/bin/security", args...)
	cmd.Stdin = strings.NewReader(stdin)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if strings.Contains(msg, "could not be found") {
			return "", errors.New("no such item in the Keychain")
		}
		if msg == "" {
			msg = err.Error()
		}
		return "", fmt.Errorf("keychain: %s", msg)
	}
	if strings.Contains(stdout.String(), "SecKeychain") && len(args) > 0 && args[0] == "-i" {
		return "", fmt.Errorf("keychain: %s", strings.TrimSpace(stdout.String()))
	}
	return stdout.String(), nil
}

func (r *Resolver) infisicalGet(ctx context.Context, ref Ref) (string, error) {
	inf := r.Infisical
	if inf == nil {
		return "", errors.New("the file has no [infisical] section")
	}
	token, err := r.infisicalToken(ctx)
	if err != nil {
		return "", err
	}
	query := url.Values{"projectId": {inf.Project}, "secretPath": {ref.Path}}
	if inf.Environment != "" {
		query.Set("environment", inf.Environment)
	}
	endpoint := strings.TrimRight(inf.Site, "/") + "/api/v4/secrets/" + url.PathEscape(ref.Name) + "?" + query.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	var body struct {
		Secret struct {
			SecretValue string `json:"secretValue"`
		} `json:"secret"`
	}
	if err := r.call(req, &body); err != nil {
		return "", err
	}
	return body.Secret.SecretValue, nil
}

func (r *Resolver) infisicalToken(ctx context.Context) (string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.token != "" && time.Now().Before(r.tokenEnd) {
		return r.token, nil
	}
	inf := r.Infisical
	id, err := r.Get(ctx, inf.ClientID)
	if err != nil {
		return "", err
	}
	secret, err := r.Get(ctx, inf.ClientSecret)
	if err != nil {
		return "", err
	}
	payload, _ := json.Marshal(map[string]string{"clientId": id, "clientSecret": secret})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		strings.TrimRight(inf.Site, "/")+"/api/v1/auth/universal-auth/login", bytes.NewReader(payload))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	var body struct {
		AccessToken string `json:"accessToken"`
		ExpiresIn   int64  `json:"expiresIn"`
	}
	if err := r.call(req, &body); err != nil {
		return "", fmt.Errorf("infisical login: %w", err)
	}
	r.token = body.AccessToken
	r.tokenEnd = time.Now().Add(time.Duration(body.ExpiresIn)*time.Second - time.Minute)
	return r.token, nil
}

func (r *Resolver) call(req *http.Request, out any) error {
	resp, err := r.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode/100 != 2 {
		var problem struct {
			Message string `json:"message"`
		}
		_ = json.Unmarshal(data, &problem)
		if problem.Message == "" {
			problem.Message = http.StatusText(resp.StatusCode)
		}
		return fmt.Errorf("infisical answered %d: %s", resp.StatusCode, problem.Message)
	}
	return json.Unmarshal(data, out)
}

func expand(file string) string {
	if rest, ok := strings.CutPrefix(file, "~/"); ok {
		home, _ := os.UserHomeDir()
		return filepath.Join(home, rest)
	}
	return file
}
