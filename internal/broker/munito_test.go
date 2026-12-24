package broker

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestMunitoTargets(t *testing.T) {
	for target, want := range map[string]string{
		"sbh_01abc.1797200435.mac@ssh.munito.run": "01abc",
		"sbx_01xyz":                "01xyz",
		"sbx_01abc@ssh.munito.run": "", // a user with a key, which does not end
		"dev@example.com":          "",
		"sbx-a":                    "",
	} {
		id, expires, ok := munitoTarget(target)
		if id != want || ok != (want != "") {
			t.Errorf("munitoTarget(%q) = %q %v", target, id, ok)
		}
		if strings.HasPrefix(target, "sbh_") && expires.Unix() != 1797200435 {
			t.Errorf("the end of %q: %v", target, expires)
		}
	}
}

// fakeMunito is the SSH access endpoint of the Munito API.
type fakeMunito struct {
	t      *testing.T
	status int
	mu     sync.Mutex
	lives  []int64
	n      atomic.Int32
}

func (f *fakeMunito) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	var id string
	if _, err := fmt.Sscanf(r.URL.Path, "/sandboxes/v1/sandboxes/sbx_%s", &id); err != nil || r.Method != http.MethodPost ||
		!strings.HasSuffix(id, "/ssh/access") || r.Header.Get("Authorization") != "Bearer test-key" {
		f.t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	id = strings.TrimSuffix(id, "/ssh/access")
	var body struct {
		ExpiresIn int64 `json:"expires_in"`
	}
	_ = json.NewDecoder(r.Body).Decode(&body)
	f.mu.Lock()
	f.lives = append(f.lives, body.ExpiresIn)
	f.mu.Unlock()
	if f.status != 0 {
		w.WriteHeader(f.status)
		return
	}
	n := f.n.Add(1)
	end := time.Now().Unix() + body.ExpiresIn
	_ = json.NewEncoder(w).Encode(map[string]any{
		"user": fmt.Sprintf("sbh_%s.%d.fresh%d", id, end, n), "host": "ssh.test", "expires_at": end,
	})
}

// asked gives the life of each SSH access that the broker asked for, in seconds.
func (f *fakeMunito) asked() []int64 {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]int64{}, f.lives...)
}

// munitoRig is a rig whose broker renews Munito SSH users through a fake API, with the key of a fake munito login.
func munitoRig(t *testing.T) (*rig, *fakeMunito) {
	r := newRig(t)
	api := &fakeMunito{t: t}
	server := httptest.NewServer(api)
	t.Cleanup(server.Close)
	auth := filepath.Join(r.d.Home, "auth.json")
	data, _ := json.Marshal(map[string]string{"apiKey": "test-key", "host": server.URL})
	_ = os.WriteFile(auth, data, 0o600)
	r.d.SSHAccess = MunitoSSHAccess(auth, server.Client())
	return r, api
}

func soon(d time.Duration) string {
	return fmt.Sprintf("sbh_01abc.%d.oldmac@ssh.test", time.Now().Add(d).Unix())
}

func TestAGrantRenewsTheSSHUserOfAMunitoSandboxBeforeItEnds(t *testing.T) {
	r, api := munitoRig(t)
	view, err := r.d.Start(context.Background(), StartRequest{Profile: "dev", Target: soon(5 * time.Minute), For: "8h"})
	if err != nil {
		t.Fatal(err)
	}
	// The user ends in five minutes, so the broker asked for one that lasts the grant and ten minutes more.
	if lives := api.asked(); api.n.Load() != 1 || len(lives) != 1 || lives[0] < 8*3600+590 || lives[0] > 8*3600+600 {
		t.Fatalf("renewals %d, lives %v", api.n.Load(), lives)
	}
	for _, target := range r.remote.targets() {
		if !strings.Contains(target, ".fresh1@") {
			t.Fatalf("an SSH connection used %q", target)
		}
	}
	// Each view still names the sandbox, and the name detaches it.
	if view.Target != "sbx_01abc" || view.Attachments[0].Target != "sbx_01abc" {
		t.Fatalf("view %+v", view)
	}
	if n := r.d.Detach("sbx_01abc"); n != 1 {
		t.Fatalf("detached %d", n)
	}
	audit, _ := os.ReadFile(filepath.Join(r.d.Home, "audit.jsonl"))
	if strings.Contains(string(audit), "mac@") || strings.Contains(string(audit), "fresh") {
		t.Fatalf("the audit holds an SSH user:\n%s", audit)
	}
}

func TestAGrantRenewsTheSSHUserAtAReconnect(t *testing.T) {
	r, api := munitoRig(t)
	var skew atomic.Int64
	r.d.Now = func() time.Time { return time.Now().Add(time.Duration(skew.Load())) }
	target := soon(time.Hour)
	if _, err := r.d.Start(context.Background(), StartRequest{Profile: "dev", Target: target, For: "8h"}); err != nil {
		t.Fatal(err)
	}
	if api.n.Load() != 0 {
		t.Fatalf("a user with an hour left was renewed")
	}
	// 55 minutes later the machine sleeps and wakes: the next tunnel needs a new user, and gets one.
	skew.Store(int64(55 * time.Minute))
	r.remote.sleep(target)
	r.remote.wake(target)
	for range 200 {
		if api.n.Load() == 1 {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if api.n.Load() != 1 {
		t.Fatalf("renewals %d", api.n.Load())
	}
	for range 200 {
		targets := r.remote.targets()
		if strings.Contains(targets[len(targets)-1], ".fresh1@") {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("the tunnel did not use the new user: %v", r.remote.targets())
}

func TestABareSandboxIDGetsItsFirstSSHUser(t *testing.T) {
	r, api := munitoRig(t)
	view, err := r.d.Start(context.Background(), StartRequest{Profile: "dev", Target: "sbx_01xyz"})
	if err != nil {
		t.Fatal(err)
	}
	if api.n.Load() != 1 || view.Target != "sbx_01xyz" {
		t.Fatalf("renewals %d, view %+v", api.n.Load(), view)
	}
	if value, err := r.client(t, "sbx_01xyz").Secret(context.Background(), "FOO"); err != nil || value != "the-foo-value" {
		t.Fatalf("a secret: %q %v", value, err)
	}
}

func TestABareSandboxIDNeedsMunitoLogin(t *testing.T) {
	r := newRig(t)
	_, err := r.d.Start(context.Background(), StartRequest{Profile: "dev", Target: "sbx_01xyz"})
	if err == nil || !strings.Contains(err.Error(), "munito login") {
		t.Fatalf("with no munito login: %v", err)
	}
	r.d.SSHAccess = MunitoSSHAccess(filepath.Join(r.d.Home, "no-auth.json"), nil)
	if _, err := r.d.Start(context.Background(), StartRequest{Profile: "dev", Target: "sbx_01xyz"}); err == nil || !strings.Contains(err.Error(), "munito login") {
		t.Fatalf("with no file of munito login: %v", err)
	}
}

func TestAUserThatLivesStaysWhenTheRenewalFails(t *testing.T) {
	r, api := munitoRig(t)
	api.status = http.StatusServiceUnavailable
	target := soon(5 * time.Minute)
	if _, err := r.d.Start(context.Background(), StartRequest{Profile: "dev", Target: target}); err != nil {
		t.Fatalf("a user with five minutes left: %v", err)
	}
	if targets := r.remote.targets(); targets[0] != target {
		t.Fatalf("targets %v", targets)
	}
	// A user that ended needs the renewal.
	if _, err := r.d.Start(context.Background(), StartRequest{Profile: "web", Target: soon(-time.Minute)}); err == nil ||
		!strings.Contains(err.Error(), "needs a new SSH user") {
		t.Fatalf("an ended user: %v", err)
	}
}
