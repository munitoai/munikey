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

	"github.com/munitoai/munikey/internal/client"
	"github.com/munitoai/munikey/internal/config"
	"github.com/munitoai/munikey/internal/github"
	"github.com/munitoai/munikey/internal/wire"
)

// sandboxes runs each remote command on this machine, in a home folder for each sandbox, and forwards each tunnel
// from the socket in that home to the broker's socket, as ssh -R does. Two SSH users of one Munito sandbox reach the
// same sandbox, as they do at Munito.
type sandboxes struct {
	t     *testing.T
	root  string
	mu    sync.Mutex
	away  map[string]bool
	cuts  map[string]context.CancelFunc
	seen  []string
	calls atomic.Int32
}

// box names the sandbox of a target.
func box(target string) string { return Redact(target) }

// targets gives each target that a command or a tunnel used, in order.
func (s *sandboxes) targets() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string{}, s.seen...)
}

func (s *sandboxes) home(target string) string {
	dir := filepath.Join(s.root, box(target))
	_ = os.MkdirAll(filepath.Join(dir, ".config"), 0o700)
	return dir
}

func (s *sandboxes) Run(ctx context.Context, target, command string, stdin io.Reader) (string, error) {
	s.calls.Add(1)
	s.mu.Lock()
	s.seen = append(s.seen, target)
	s.mu.Unlock()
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
	s.seen = append(s.seen, target)
	if s.away[box(target)] {
		s.mu.Unlock()
		time.Sleep(50 * time.Millisecond)
		return errors.New("the machine sleeps")
	}
	ctx, cut := context.WithCancel(ctx)
	s.cuts[box(target)] = cut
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
	s.away[box(target)] = true
	cut := s.cuts[box(target)]
	s.mu.Unlock()
	if cut != nil {
		cut()
	}
}

// wake lets the tunnel of a target come back.
func (s *sandboxes) wake(target string) {
	s.mu.Lock()
	delete(s.away, box(target))
	s.mu.Unlock()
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
	// full names are the repositories that each token holds, such as "acme/app".
	full []string
}

func (f *fakeGitHub) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch {
	case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/access_tokens"):
		n := f.minted.Add(1)
		f.mu.Lock()
		repositories := []map[string]string{}
		for _, name := range f.full {
			repositories = append(repositories, map[string]string{"full_name": name})
		}
		f.mu.Unlock()
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]any{"token": fmt.Sprintf("ghs_%d", n), "expires_at": time.Now().Add(time.Hour),
			"repositories": repositories})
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
	cfgFile := filepath.Join(dir, "munikey.toml")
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
[profiles.dev.mcp.linear]
url = "%[4]s/mcp"
client_id = "lin-client"
token = "file:%[3]s"
authorize = "%[4]s/oauth/authorize"
token_url = "%[4]s/oauth/token"
revoke_url = "%[4]s/oauth/revoke"
authorize_params = { actor = "app" }
deny_tools = ["delete_*"]
away = "lease"
[profiles.dev.secrets]
FOO = "env:BROKER_TEST_FOO"

[profiles.ops]
max_grant = "2h"
[profiles.ops.secrets]
FOO = "env:BROKER_TEST_FOO"

[profiles.web]
max_grant = "2h"
egress = true
[profiles.web.github]
app_client_id = "Iv23li"
private_key = "file:%[1]s"
installation_id = 7
repositories = ["acme/app"]
permissions = { contents = "read" }
api = %[2]q
[profiles.web.secrets]
FOO = "env:BROKER_TEST_FOO"
[[profiles.web.http]]
host = "api.example.test"
header = "X-Api-Key"
value = "{secret:FOO}"
`, keyFile, ghServer.URL, tokens, linServer.URL, fakeClient)), 0o600)
	home := filepath.Join(dir, "home")
	_ = os.MkdirAll(filepath.Join(home, "s"), 0o700)
	remote := &sandboxes{t: t, root: filepath.Join(dir, "sb"), away: map[string]bool{}, cuts: map[string]context.CancelFunc{}}
	approve := &answers{yes: true}
	d := &Daemon{Home: home, ConfigPath: cfgFile, Remote: remote, Approver: approve, Audit: NewAudit(filepath.Join(home, "audit.jsonl"))}
	d.Connector = NewConnector(home, cfgFile)
	d.Connector.MunitoAuth = filepath.Join(dir, "no-munito-login")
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
	_ = client.GitHelper(ctx, func() (client.Credentials, error) { return c, nil }, "get", in, &out, &errOut)
	if !strings.Contains(out.String(), "username=x-access-token\npassword=ghs_2\n") {
		t.Fatalf("git helper: %q %q", out.String(), errOut.String())
	}
	if value, err := c.Secret(ctx, "FOO"); err != nil || value != "the-foo-value" {
		t.Fatalf("secret %q %v", value, err)
	}
	if _, err := c.Secret(ctx, "BAR"); err == nil {
		t.Fatal("a secret outside the profile")
	}
	if _, err := c.Token(ctx, wire.MCPService("linear"), ""); err != nil {
		t.Fatalf("a linear lease: %v", err)
	}
	config, _ := exec.Command("git", "config", "--file", filepath.Join(r.remote.home("sbx-1"), ".gitconfig"),
		"credential.https://github.com.helper").Output()
	if !strings.HasSuffix(strings.TrimSpace(string(config)), "munikey-client git") {
		t.Fatalf("git helper config %q", config)
	}
	// The profile has no egress, so the shells of the sandbox stay as they are.
	if c.Grant.Services.Egress != nil {
		t.Fatalf("egress %+v", c.Grant.Services.Egress)
	}
	if _, err := os.Stat(filepath.Join(r.remote.home("sbx-1"), ".bashrc")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a hook without egress: %v", err)
	}
	// munikey-client is on the PATH all the same, through a link. Root gets it in /usr/local/bin.
	if os.Getuid() != 0 {
		link := filepath.Join(r.remote.home("sbx-1"), ".local", "bin", "munikey-client")
		if dest, err := os.Readlink(link); err != nil || !strings.HasSuffix(dest, "/.munikey/bin/munikey-client") {
			t.Fatalf("client link %q: %v", dest, err)
		}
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

func TestATokenThatHoldsARepositoryOfAnotherAccountEndsRevoked(t *testing.T) {
	r := newRig(t)
	// GitHub mints by name only, so an installation of another account can give its own "app".
	r.github.mu.Lock()
	r.github.full = []string{"other/app"}
	r.github.mu.Unlock()
	ctx := context.Background()
	if _, err := r.d.Start(ctx, StartRequest{Profile: "dev", Target: "sbx-1"}); err != nil {
		t.Fatal(err)
	}
	token, err := r.client(t, "sbx-1").Token(ctx, "github", "acme/app")
	if err == nil || token.Token != "" || !strings.Contains(err.Error(), "other/app") {
		t.Fatalf("token %+v %v", token, err)
	}
	r.github.mu.Lock()
	defer r.github.mu.Unlock()
	if strings.Join(r.github.revoked, ",") != "ghs_1" {
		t.Fatalf("github revoked %v", r.github.revoked)
	}
}

func TestAProfileThatNamesAnotherAccountGetsNoToken(t *testing.T) {
	s := NewServices()
	s.NewMinter = func(string) *github.Minter {
		t.Fatal("the broker asked GitHub")
		return nil
	}
	g := &grant{profile: &config.Profile{GitHub: &config.GitHub{AppClientID: "Iv23li", PrivateKey: "file:/nonexistent",
		InstallationID: 7, InstallationAccount: "acme", Repositories: []string{"acme/app", "other/app"}}}}
	if _, err := s.GitHub(context.Background(), g, "acme/app"); err == nil || !strings.Contains(err.Error(), "other/app is not a repository of acme") {
		t.Fatalf("got %v", err)
	}
}

func TestTheMCPEndpointHidesDeniedToolsThroughTheBrokerAndThroughALease(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	if _, err := r.d.Start(ctx, StartRequest{Profile: "dev", Target: "sbx-m"}); err != nil {
		t.Fatal(err)
	}
	c := r.client(t, "sbx-m")
	address := serveDaemon(t, c.Dir, client.ServeOptions{}).MCP
	password, _ := os.ReadFile(filepath.Join(c.Dir, wire.PasswordName))
	post := func(authorization string) (int, string) {
		req, _ := http.NewRequest(http.MethodPost, "http://"+address+"/linear", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`))
		req.Header.Set("Content-Type", "application/json")
		if authorization != "" {
			req.Header.Set("Authorization", authorization)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		data, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(data)
	}
	// Each user of the sandbox can reach the port, so the port asks for the password of the sandbox user.
	if status, _ := post(""); status != http.StatusUnauthorized {
		t.Fatalf("no password: %d", status)
	}
	if status, _ := post("Bearer wrong"); status != http.StatusUnauthorized {
		t.Fatalf("a wrong password: %d", status)
	}
	if _, body := post("Bearer " + strings.TrimSpace(string(password))); !strings.Contains(body, "list_issues") || strings.Contains(body, "delete_issue") {
		t.Fatalf("through the broker: %s", body)
	}
	r.remote.sleep("sbx-m")
	for c.Reachable(ctx) {
		time.Sleep(20 * time.Millisecond)
	}
	// An MCP client that starts a command needs no password: the bridge reaches the daemon through its socket.
	local, err := client.Connect(c.Dir)
	if err != nil {
		t.Fatal(err)
	}
	var out strings.Builder
	in := strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}` + "\n")
	if err := client.MCPStdio(ctx, local, "linear", in, &out); err != nil {
		t.Fatal(err)
	}
	if body := out.String(); !strings.Contains(body, "list_issues") || strings.Contains(body, "delete_issue") || strings.Count(body, "\n") != 1 {
		t.Fatalf("through the lease and the bridge: %q", body)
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

func freeAddress(t *testing.T) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	return listener.Addr().String()
}

// serveDaemon runs the daemon of a sandbox until the test ends, and waits until its socket answers.
func serveDaemon(t *testing.T, dir string, opts client.ServeOptions) client.ServeOptions {
	t.Helper()
	opts.MCP, opts.Proxy = freeAddress(t), freeAddress(t)
	ctx, stop := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- client.Serve(ctx, dir, opts) }()
	t.Cleanup(func() {
		stop()
		<-done
	})
	for range 100 {
		if _, err := client.Connect(dir); err == nil {
			return opts
		}
		select {
		case err := <-done:
			t.Fatalf("the daemon stopped: %v", err)
		case <-time.After(20 * time.Millisecond):
		}
	}
	t.Fatal("the daemon never answered")
	return opts
}

func TestTheDaemonKeepsLeasesInMemoryAndStopsTheRestWhileTheMachineSleeps(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	view, err := r.d.Start(ctx, StartRequest{Profile: "dev", Target: "sbx-d"})
	if err != nil {
		t.Fatal(err)
	}
	c := r.client(t, "sbx-d")
	now := time.Now()
	d := client.NewDaemon(c.Dir)
	d.Now = func() time.Time { return now }

	lease, err := d.Token(ctx, "github", "")
	if err != nil || !lease.Lease {
		t.Fatalf("a lease: %+v %v", lease, err)
	}
	if again, _ := d.Token(ctx, "github", ""); again.Token != lease.Token || r.github.minted.Load() != 1 {
		t.Fatalf("the daemon minted again: %+v, %d", again, r.github.minted.Load())
	}
	if value, err := d.Secret(ctx, "FOO"); err != nil || value != "the-foo-value" {
		t.Fatalf("a secret: %q %v", value, err)
	}
	if _, err := d.Token(ctx, "github", "acme/secret-plans"); err == nil || !strings.Contains(err.Error(), "no access") {
		t.Fatalf("another repository: %v", err)
	}
	// No file of the sandbox holds the lease: the daemon keeps it in memory.
	_ = filepath.WalkDir(r.remote.home("sbx-d"), func(path string, entry os.DirEntry, err error) error {
		if err == nil && !entry.IsDir() {
			if data, _ := os.ReadFile(path); strings.Contains(string(data), lease.Token) {
				t.Errorf("%s holds the lease", path)
			}
		}
		return nil
	})

	// The machine sleeps. Once the broker misses its 30 seconds, the lease still works, and the secret stops.
	r.remote.sleep("sbx-d")
	for c.Reachable(ctx) {
		time.Sleep(20 * time.Millisecond)
	}
	now = now.Add(31 * time.Second)
	if token, err := d.Token(ctx, "github", "acme/app"); err != nil || token.Token != lease.Token {
		t.Fatalf("a lease while away: %+v %v", token, err)
	}
	if _, err := d.Secret(ctx, "FOO"); !errors.Is(err, client.ErrAway) {
		t.Fatalf("a secret while away: %v", err)
	}
	// A lease ends at its own end, even while the grant lives.
	now = lease.ExpiresAt
	if _, err := d.Token(ctx, "github", ""); !errors.Is(err, client.ErrAway) {
		t.Fatalf("an ended lease: %v", err)
	}

	// The person revokes: the grant file leaves the sandbox, and the daemon drops each credential.
	if err := r.d.Revoke(view.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Token(ctx, "github", ""); !errors.Is(err, client.ErrNoGrant) {
		t.Fatalf("after the revocation: %v", err)
	}
}

func TestTheLocalSocketGivesWhatTheDaemonGives(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	if _, err := r.d.Start(ctx, StartRequest{Profile: "dev", Target: "sbx-l"}); err != nil {
		t.Fatal(err)
	}
	c := r.client(t, "sbx-l")
	serveDaemon(t, c.Dir, client.ServeOptions{})
	local, err := client.Connect(c.Dir)
	if err != nil {
		t.Fatal(err)
	}
	if token, err := local.Token(ctx, "github", "acme/app"); err != nil || !strings.HasPrefix(token.Token, "ghs_") {
		t.Fatalf("token %+v %v", token, err)
	}
	if _, err := local.Token(ctx, "github", "acme/secret-plans"); !errors.As(err, new(client.Refused)) {
		t.Fatalf("a refusal: %v", err)
	}
	if value, err := local.Secret(ctx, "FOO"); err != nil || value != "the-foo-value" {
		t.Fatalf("secret %q %v", value, err)
	}
	// The daemon gets a lease of each service whose profile chose one, as soon as it starts.
	var st client.Status
	for range 100 {
		if st, err = local.Status(ctx); err == nil && len(st.Leases) == 2 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err != nil || !st.Reachable || len(st.Leases) != 2 {
		t.Fatalf("status %+v %v", st, err)
	}
	info, _ := os.Stat(filepath.Join(c.Dir, wire.LocalName))
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("the socket has mode %v", info.Mode())
	}
	// A second daemon of the same version leaves the first in its place.
	if err := client.Serve(ctx, c.Dir, client.ServeOptions{MCP: freeAddress(t), Proxy: freeAddress(t)}); !errors.Is(err, client.ErrRunning) {
		t.Fatalf("a second daemon: %v", err)
	}
}
