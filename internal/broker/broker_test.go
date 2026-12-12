package broker

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/munitoai/broker/internal/client"
	"github.com/munitoai/broker/internal/wire"
)

// sandboxes runs each remote command on this machine, in a home folder for each target, and forwards each tunnel
// from the socket in that home to the broker's socket, as ssh -R does.
type sandboxes struct {
	t     *testing.T
	root  string
	mu    sync.Mutex
	away  map[string]bool
	cuts  map[string]context.CancelFunc
	calls atomic.Int32
}

func (s *sandboxes) home(target string) string {
	dir := filepath.Join(s.root, target)
	_ = os.MkdirAll(filepath.Join(dir, ".config"), 0o700)
	return dir
}

func (s *sandboxes) Run(ctx context.Context, target, command string, stdin io.Reader) (string, error) {
	s.calls.Add(1)
	cmd := exec.CommandContext(ctx, "sh", "-c", command)
	home := s.home(target)
	cmd.Env = append(os.Environ(), "HOME="+home, "XDG_CONFIG_HOME="+filepath.Join(home, ".config"), "GIT_CONFIG_NOSYSTEM=1")
	cmd.Stdin = stdin
	var out, errOut bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errOut
	if err := cmd.Run(); err != nil {
		return out.String(), fmt.Errorf("%w: %s", err, errOut.String())
	}
	return out.String(), nil
}

func (s *sandboxes) Tunnel(ctx context.Context, target, remoteSock, localSock string) error {
	s.mu.Lock()
	if s.away[target] {
		s.mu.Unlock()
		time.Sleep(50 * time.Millisecond)
		return errors.New("the machine sleeps")
	}
	ctx, cut := context.WithCancel(ctx)
	s.cuts[target] = cut
	s.mu.Unlock()
	listener, err := net.Listen("unix", remoteSock)
	if err != nil {
		return err
	}
	// As with ssh, the end of the tunnel ends each connection through it.
	var open sync.Map
	go func() {
		<-ctx.Done()
		_ = listener.Close()
		open.Range(func(key, _ any) bool {
			_ = key.(net.Conn).Close()
			return true
		})
	}()
	for {
		conn, err := listener.Accept()
		if err != nil {
			_ = os.Remove(remoteSock)
			if ctx.Err() != nil {
				return errors.New("cut")
			}
			return err
		}
		open.Store(conn, true)
		go func() {
			defer open.Delete(conn)
			defer conn.Close()
			back, err := net.Dial("unix", localSock)
			if err != nil {
				return
			}
			defer back.Close()
			go func() { _, _ = io.Copy(back, conn) }()
			_, _ = io.Copy(conn, back)
		}()
	}
}

// sleep cuts the tunnel of a target and keeps it down, as when the person's machine sleeps.
func (s *sandboxes) sleep(target string) {
	s.mu.Lock()
	s.away[target] = true
	cut := s.cuts[target]
	s.mu.Unlock()
	if cut != nil {
		cut()
	}
}

type answers struct {
	mu   sync.Mutex
	yes  bool
	seen []string
}

func (a *answers) Approve(_ context.Context, question Approval) (bool, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.seen = append(a.seen, question.Message)
	return a.yes, nil
}

func (a *answers) count() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return len(a.seen)
}

type fakeGitHub struct {
	minted  atomic.Int32
	mu      sync.Mutex
	revoked []string
}

func (f *fakeGitHub) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch {
	case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/access_tokens"):
		n := f.minted.Add(1)
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]any{"token": fmt.Sprintf("ghs_%d", n), "expires_at": time.Now().Add(time.Hour)})
	case r.Method == http.MethodDelete:
		f.mu.Lock()
		f.revoked = append(f.revoked, strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "))
		f.mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	}
}

type fakeLinear struct {
	mu      sync.Mutex
	bearers []string
	revoked []string
}

func (f *fakeLinear) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	switch r.URL.Path {
	case "/mcp":
		f.bearers = append(f.bearers, r.Header.Get("Authorization"))
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"list_issues"},{"name":"delete_issue"}]}}`)
	case "/oauth/revoke":
		_ = r.ParseForm()
		f.revoked = append(f.revoked, r.Form.Get("token"))
	case "/oauth/token":
		_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "lin_2", "refresh_token": "ref_2", "expires_in": 86399})
	}
}

func shortDir(t *testing.T) string {
	// A Unix socket path must stay short, so the test does not use the long temporary folder of macOS.
	dir, err := os.MkdirTemp("/tmp", "mb")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

type rig struct {
	d       *Daemon
	remote  *sandboxes
	approve *answers
	github  *fakeGitHub
	linear  *fakeLinear
	tokens  string
}

func newRig(t *testing.T) *rig {
	t.Helper()
	dir := shortDir(t)
	gh, lin := &fakeGitHub{}, &fakeLinear{}
	ghServer, linServer := httptest.NewServer(gh), httptest.NewServer(lin)
	t.Cleanup(ghServer.Close)
	t.Cleanup(linServer.Close)
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	keyFile := filepath.Join(dir, "app.pem")
	_ = os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}), 0o600)
	tokens := filepath.Join(dir, "linear.json")
	set, _ := json.Marshal(map[string]any{"access_token": "lin_1", "refresh_token": "ref_1", "expires_at": time.Now().Add(20 * time.Hour)})
	_ = os.WriteFile(tokens, set, 0o600)
	t.Setenv("BROKER_TEST_FOO", "the-foo-value")
	fakeClient := filepath.Join(dir, "client")
	_ = os.WriteFile(fakeClient, []byte("#!/bin/sh\nexit 0\n"), 0o755)
	cfgFile := filepath.Join(dir, "broker.toml")
	_ = os.WriteFile(cfgFile, []byte(fmt.Sprintf(`
[client]
linux_amd64 = %[5]q
linux_arm64 = %[5]q

[profiles.dev]
max_grant = "24h"
[profiles.dev.github]
app_client_id = "Iv23li"
private_key = "file:%[1]s"
installation_id = 7
repositories = ["acme/app"]
permissions = { contents = "write" }
away = "lease"
api = %[2]q
[profiles.dev.linear]
client_id = "lin-client"
token = "file:%[3]s"
mcp = "%[4]s/mcp"
api = %[4]q
deny_tools = ["delete_*"]
away = "lease"
[profiles.dev.secrets]
FOO = "env:BROKER_TEST_FOO"

[profiles.ops]
max_grant = "2h"
[profiles.ops.secrets]
FOO = "env:BROKER_TEST_FOO"
`, keyFile, ghServer.URL, tokens, linServer.URL, fakeClient)), 0o600)
	home := filepath.Join(dir, "home")
	_ = os.MkdirAll(filepath.Join(home, "s"), 0o700)
	remote := &sandboxes{t: t, root: filepath.Join(dir, "sb"), away: map[string]bool{}, cuts: map[string]context.CancelFunc{}}
	approve := &answers{yes: true}
	d := &Daemon{Home: home, ConfigPath: cfgFile, Remote: remote, Approver: approve, Audit: NewAudit(filepath.Join(home, "audit.jsonl"))}
	t.Cleanup(func() { d.endAll("the test ended") })
	return &rig{d: d, remote: remote, approve: approve, github: gh, linear: lin, tokens: tokens}
}

func (r *rig) client(t *testing.T, target string) *client.Client {
	t.Helper()
	dir := filepath.Join(r.remote.home(target), wire.Dir)
	var c *client.Client
	var err error
	for range 100 {
		if c, err = client.Open(dir); err == nil && c.Reachable(context.Background()) {
			return c
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("the client in %s never reached the broker: %v", target, err)
	return nil
}

func TestAGrantGivesItsProfileAndOnlyItsProfileThroughTheTunnel(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	view, err := r.d.Start(ctx, StartRequest{Profile: "dev", Target: "sbx-1"})
	if err != nil {
		t.Fatal(err)
	}
	if r.approve.count() != 1 || !strings.Contains(r.approve.seen[0], "sbx-1") || !strings.Contains(r.approve.seen[0], "acme/app") {
		t.Fatalf("approval %v", r.approve.seen)
	}
	c := r.client(t, "sbx-1")
	if c.Grant.Grant != view.ID || c.Grant.Services.GitHub.Away != "lease" {
		t.Fatalf("grant file %+v", c.Grant)
	}
	info, _ := os.Stat(filepath.Join(r.remote.home("sbx-1"), wire.Dir, wire.GrantName))
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("the grant file has mode %v", info.Mode())
	}
	// The client was missing, so the broker copied it in.
	if _, err := os.Stat(filepath.Join(r.remote.home("sbx-1"), wire.Dir, "bin", wire.ClientName)); err != nil {
		t.Fatal(err)
	}
	token, err := c.Token(ctx, "github", "acme/app")
	if err != nil || token.Token != "ghs_1" || !token.Lease {
		t.Fatalf("token %+v %v", token, err)
	}
	if _, err := c.Token(ctx, "github", "acme/secret-plans"); err == nil || !strings.Contains(err.Error(), "no access") {
		t.Fatalf("another repository: %v", err)
	}
	var out, errOut bytes.Buffer
	in := strings.NewReader("protocol=https\nhost=github.com\npath=acme/app.git\n\n")
	_ = client.GitHelper(ctx, c.Dir, "get", in, &out, &errOut)
	if !strings.Contains(out.String(), "username=x-access-token\npassword=ghs_2\n") {
		t.Fatalf("git helper: %q %q", out.String(), errOut.String())
	}
	if value, err := c.Secret(ctx, "FOO"); err != nil || value != "the-foo-value" {
		t.Fatalf("secret %q %v", value, err)
	}
	if _, err := c.Secret(ctx, "BAR"); err == nil {
		t.Fatal("a secret outside the profile")
	}
	if _, err := c.Token(ctx, "linear", ""); err != nil {
		t.Fatalf("a linear lease: %v", err)
	}
	config, _ := exec.Command("git", "config", "--file", filepath.Join(r.remote.home("sbx-1"), ".gitconfig"),
		"credential.https://github.com.helper").Output()
	if !strings.HasSuffix(strings.TrimSpace(string(config)), "munito-broker-client git") {
		t.Fatalf("git helper config %q", config)
	}

	// The machine sleeps: the leases keep working until they end, and a static secret stops.
	r.remote.sleep("sbx-1")
	for range 100 {
		if !c.Reachable(ctx) {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if token, err := c.Token(ctx, "github", ""); err != nil || token.Token != "ghs_2" {
		t.Fatalf("a lease while away: %+v %v", token, err)
	}
	if _, err := c.Secret(ctx, "FOO"); !errors.Is(err, client.ErrAway) {
		t.Fatalf("a secret while away: %v", err)
	}

	// The person revokes: the broker ends each lease, and the grant leaves the sandbox.
	if err := r.d.Revoke(view.ID); err != nil {
		t.Fatal(err)
	}
	if strings.Join(r.github.revoked, ",") != "ghs_1,ghs_2" {
		t.Fatalf("github revoked %v", r.github.revoked)
	}
	if strings.Join(r.linear.revoked, ",") != "lin_1" {
		t.Fatalf("linear revoked %v", r.linear.revoked)
	}
	saved, _ := os.ReadFile(r.tokens)
	if !strings.Contains(string(saved), "ref_2") {
		t.Fatalf("the broker did not save the rotated sign-in: %s", saved)
	}
	if _, err := client.Open(c.Dir); err == nil {
		t.Fatal("the grant file stayed in the sandbox")
	}
	audit, _ := os.ReadFile(filepath.Join(r.d.Home, "audit.jsonl"))
	for _, secret := range []string{"ghs_", "the-foo-value", "lin_", "ref_"} {
		if strings.Contains(string(audit), secret) {
			t.Fatalf("the audit trail holds %q", secret)
		}
	}
	for _, event := range []string{`"event":"grant"`, `"event":"attach"`, `"event":"token"`, `"outcome":"refused"`, `"outcome":"ended"`} {
		if !strings.Contains(string(audit), event) {
			t.Fatalf("the audit trail lacks %s", event)
		}
	}
}

func TestTheMCPEndpointHidesDeniedToolsThroughTheBrokerAndThroughALease(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	if _, err := r.d.Start(ctx, StartRequest{Profile: "dev", Target: "sbx-m"}); err != nil {
		t.Fatal(err)
	}
	c := r.client(t, "sbx-m")
	listener, _ := net.Listen("tcp", "127.0.0.1:0")
	address := listener.Addr().String()
	_ = listener.Close()
	serveCtx, stop := context.WithCancel(ctx)
	defer stop()
	go func() { _ = client.ServeMCP(serveCtx, c.Dir, address) }()
	list := func() string {
		for range 50 {
			resp, err := http.Post("http://"+address+"/linear", "application/json", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`))
			if err == nil {
				data, _ := io.ReadAll(resp.Body)
				_ = resp.Body.Close()
				return string(data)
			}
			time.Sleep(20 * time.Millisecond)
		}
		t.Fatal("the MCP endpoint never answered")
		return ""
	}
	if body := list(); !strings.Contains(body, "list_issues") || strings.Contains(body, "delete_issue") {
		t.Fatalf("through the broker: %s", body)
	}
	r.remote.sleep("sbx-m")
	for c.Reachable(ctx) {
		time.Sleep(20 * time.Millisecond)
	}
	if body := list(); !strings.Contains(body, "list_issues") || strings.Contains(body, "delete_issue") {
		t.Fatalf("through the lease: %s", body)
	}
	r.linear.mu.Lock()
	defer r.linear.mu.Unlock()
	for _, bearer := range r.linear.bearers {
		if bearer != "Bearer lin_1" {
			t.Fatalf("bearers %v", r.linear.bearers)
		}
	}
	if len(r.linear.bearers) != 2 {
		t.Fatalf("bearers %v", r.linear.bearers)
	}
}

func TestAGrantForAllSandboxesAsksOnceAndAttachesEachSandbox(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	view, err := r.d.Start(ctx, StartRequest{Profile: "ops", All: true, For: "1h"})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(r.approve.seen[0], "ALL sandboxes") {
		t.Fatalf("approval %v", r.approve.seen)
	}
	for _, target := range []string{"sbx-a", "sbx-b"} {
		if _, err := r.d.AttachAll(ctx, AttachRequest{Target: target}); err != nil {
			t.Fatal(err)
		}
		if value, err := r.client(t, target).Secret(ctx, "FOO"); err != nil || value != "the-foo-value" {
			t.Fatalf("%s: %q %v", target, value, err)
		}
	}
	if r.approve.count() != 1 {
		t.Fatalf("asked %d times", r.approve.count())
	}
	if n := r.d.Detach("sbx-a"); n != 1 {
		t.Fatalf("detached %d", n)
	}
	if _, err := client.Open(filepath.Join(r.remote.home("sbx-a"), wire.Dir)); err == nil {
		t.Fatal("the detached sandbox kept its grant")
	}
	if got := r.d.List(); len(got) != 1 || got[0].ID != view.ID || len(got[0].Attachments) != 1 {
		t.Fatalf("list %+v", got)
	}
	if _, err := r.d.Start(ctx, StartRequest{Profile: "ops", All: true, For: "3h"}); err == nil {
		t.Fatal("a grant longer than max_grant")
	}
}

func TestADeniedApprovalStartsNothing(t *testing.T) {
	r := newRig(t)
	r.approve.yes = false
	if _, err := r.d.Start(context.Background(), StartRequest{Profile: "dev", Target: "sbx-x"}); err == nil {
		t.Fatal("the grant started")
	}
	if len(r.d.List()) != 0 || r.remote.calls.Load() != 0 {
		t.Fatal("a denied grant reached the sandbox")
	}
}

func TestAGrantEndsAtItsEnd(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	if _, err := r.d.Start(ctx, StartRequest{Profile: "ops", Target: "sbx-e", For: "1500ms"}); err != nil {
		t.Fatal(err)
	}
	c := r.client(t, "sbx-e")
	if _, err := c.Secret(ctx, "FOO"); err != nil {
		t.Fatal(err)
	}
	for range 100 {
		if len(r.d.List()) == 0 {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if len(r.d.List()) != 0 {
		t.Fatal("the grant outlived its end")
	}
	if _, err := c.Secret(ctx, "FOO"); err == nil {
		t.Fatal("the sandbox still gets the secret")
	}
}
