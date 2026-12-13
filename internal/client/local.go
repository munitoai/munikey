package client

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/munitoai/munikey/internal/wire"
)

// localProblem is a refusal of the daemon. Kind lets the tool tell an absent broker from a refusal.
type localProblem struct {
	Error string `json:"error"`
	Kind  string `json:"kind,omitempty"`
}

// localHandler is the API of the daemon on its socket, for the tools of the sandbox user.
func (d *Daemon) localHandler(quit func()) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/token", func(w http.ResponseWriter, r *http.Request) {
		var req wire.TokenRequest
		if json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&req) != nil {
			localJSON(w, http.StatusBadRequest, localProblem{Error: "bad request"})
			return
		}
		token, err := d.Token(r.Context(), req.Service, req.Repository)
		localAnswer(w, token, err)
	})
	mux.HandleFunc("POST /v1/secret", func(w http.ResponseWriter, r *http.Request) {
		var req wire.SecretRequest
		if json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&req) != nil {
			localJSON(w, http.StatusBadRequest, localProblem{Error: "bad request"})
			return
		}
		value, err := d.Secret(r.Context(), req.Name)
		localAnswer(w, wire.SecretResponse{Value: value}, err)
	})
	mux.HandleFunc("GET /v1/status", func(w http.ResponseWriter, r *http.Request) {
		localJSON(w, http.StatusOK, d.status(r.Context()))
	})
	mux.HandleFunc("POST /v1/quit", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
		go quit()
	})
	return mux
}

func localAnswer(w http.ResponseWriter, v any, err error) {
	if err == nil {
		localJSON(w, http.StatusOK, v)
		return
	}
	var refused Refused
	switch {
	case errors.As(err, &refused):
		localJSON(w, http.StatusForbidden, localProblem{Error: string(refused), Kind: "refused"})
	case errors.Is(err, ErrAway):
		localJSON(w, http.StatusServiceUnavailable, localProblem{Error: err.Error(), Kind: "away"})
	case errors.Is(err, ErrNoGrant):
		localJSON(w, http.StatusServiceUnavailable, localProblem{Error: err.Error(), Kind: "none"})
	default:
		localJSON(w, http.StatusBadGateway, localProblem{Error: err.Error()})
	}
}

func localJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// Local talks to the daemon of the sandbox through its socket.
type Local struct {
	HTTP *http.Client
}

// Connect reaches the daemon, and fails when no daemon listens.
func Connect(dir string) (*Local, error) {
	sock := filepath.Join(dir, wire.LocalName)
	conn, err := net.DialTimeout("unix", sock, time.Second)
	if err != nil {
		return nil, err
	}
	_ = conn.Close()
	transport := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", sock)
		},
	}
	return &Local{HTTP: &http.Client{Transport: transport}}, nil
}

func (l *Local) Token(ctx context.Context, service, repository string) (wire.TokenResponse, error) {
	var token wire.TokenResponse
	err := l.call(ctx, http.MethodPost, "/v1/token", wire.TokenRequest{Service: service, Repository: repository}, &token)
	return token, err
}

func (l *Local) Secret(ctx context.Context, name string) (string, error) {
	var answer wire.SecretResponse
	err := l.call(ctx, http.MethodPost, "/v1/secret", wire.SecretRequest{Name: name}, &answer)
	return answer.Value, err
}

func (l *Local) Status(ctx context.Context) (Status, error) {
	var st Status
	err := l.call(ctx, http.MethodGet, "/v1/status", nil, &st)
	return st, err
}

// Quit asks the daemon to stop.
func (l *Local) Quit(ctx context.Context) error {
	return l.call(ctx, http.MethodPost, "/v1/quit", struct{}{}, nil)
}

func (l *Local) call(ctx context.Context, method, path string, body, out any) error {
	ctx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	var payload io.Reader
	if body != nil {
		data, _ := json.Marshal(body)
		payload = bytes.NewReader(data)
	}
	req, err := http.NewRequestWithContext(ctx, method, "http://munikey-client"+path, payload)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := l.HTTP.Do(req)
	if err != nil {
		return fmt.Errorf("the daemon of munikey-client: %w", err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode == http.StatusNoContent {
		return nil
	}
	if resp.StatusCode != http.StatusOK {
		var problem localProblem
		_ = json.Unmarshal(data, &problem)
		switch problem.Kind {
		case "refused":
			return Refused(problem.Error)
		case "away":
			return ErrAway
		case "none":
			return ErrNoGrant
		}
		if problem.Error == "" {
			problem.Error = http.StatusText(resp.StatusCode)
		}
		return errors.New(problem.Error)
	}
	return json.Unmarshal(data, out)
}

// Start starts the daemon in a session of its own, so it outlives the shell that started it, and waits until it
// answers.
func Start(dir string) (*Local, error) {
	exe, err := os.Executable()
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	logFile, err := os.OpenFile(filepath.Join(dir, "serve.log"), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return nil, err
	}
	defer logFile.Close()
	cmd := exec.Command(exe, "serve")
	cmd.Stdout, cmd.Stderr = logFile, logFile
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	_ = cmd.Process.Release()
	for range 50 {
		if local, err := Connect(dir); err == nil {
			return local, nil
		}
		time.Sleep(100 * time.Millisecond)
	}
	return nil, fmt.Errorf("the daemon did not start; see %s", filepath.Join(dir, "serve.log"))
}

// Env prints the shell commands that send the HTTPS requests of a shell through the proxy of the grant, and the
// placeholder variables of the grant. It prints nothing when the grant has no egress or the proxy cannot run, so a
// shell that reads it never loses its network.
func Env(dir string, w io.Writer, start func() error) error {
	data, err := os.ReadFile(filepath.Join(dir, wire.GrantName))
	if err != nil {
		return nil
	}
	var file wire.GrantFile
	if json.Unmarshal(data, &file) != nil || file.Services.Egress == nil || !time.Now().Before(file.Expires) {
		return nil
	}
	if _, err := Connect(dir); err != nil && (start == nil || start() != nil) {
		return nil
	}
	bundle, ca := filepath.Join(dir, wire.BundleName), filepath.Join(dir, wire.CAName)
	password, err := os.ReadFile(filepath.Join(dir, wire.PasswordName))
	if err != nil {
		return nil
	}
	if _, err := os.Stat(bundle); err != nil {
		return nil
	}
	proxy := "http://munikey:" + strings.TrimSpace(string(password)) + "@" + wire.ProxyAddress
	noProxy := mergeList(os.Getenv("NO_PROXY"), "localhost", "127.0.0.1", "::1")
	vars := [][2]string{
		{"HTTPS_PROXY", proxy}, {"https_proxy", proxy}, {"NO_PROXY", noProxy}, {"no_proxy", noProxy},
		{"SSL_CERT_FILE", bundle}, {"REQUESTS_CA_BUNDLE", bundle}, {"CURL_CA_BUNDLE", bundle}, {"GIT_SSL_CAINFO", bundle},
		{"NODE_EXTRA_CA_CERTS", ca}, {"NODE_USE_ENV_PROXY", "1"},
	}
	names := make([]string, 0, len(file.Services.Egress.Env))
	for name := range file.Services.Egress.Env {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		vars = append(vars, [2]string{name, file.Services.Egress.Env[name]})
	}
	for _, v := range vars {
		fmt.Fprintf(w, "export %s=%s\n", v[0], shellQuote(v[1]))
	}
	return nil
}

func mergeList(existing string, items ...string) string {
	for _, item := range strings.Split(existing, ",") {
		if item = strings.TrimSpace(item); item != "" && !slices.Contains(items, item) {
			items = append(items, item)
		}
	}
	return strings.Join(items, ",")
}

func shellQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'"'"'`) + "'" }
