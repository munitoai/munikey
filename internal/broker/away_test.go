package broker

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/munitoai/munikey/internal/client"
)

func TestAProfileOfLeasesKeepsItsSecretsWhileTheMachineSleeps(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	cfg, _ := os.ReadFile(r.d.ConfigPath)
	_ = os.WriteFile(r.d.ConfigPath, append(cfg, []byte(`
[profiles.sleep]
away = "lease"
[profiles.sleep.secrets]
FOO = "env:BROKER_TEST_FOO"
`)...), 0o600)
	if _, err := r.d.Start(ctx, StartRequest{Profile: "sleep", Target: "sbx-s"}); err != nil {
		t.Fatal(err)
	}
	c := r.client(t, "sbx-s")

	// The daemon gets each leased secret as soon as it starts, and shows it in its status.
	serveDaemon(t, c.Dir, client.ServeOptions{})
	local, err := client.Connect(c.Dir)
	if err != nil {
		t.Fatal(err)
	}
	var st client.Status
	for range 100 {
		if st, err = local.Status(ctx); err == nil && len(st.Leases) == 1 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err != nil || len(st.Leases) != 1 || st.Leases[0].Service != "secret:FOO" {
		t.Fatalf("status %+v %v", st, err)
	}

	now := time.Now()
	d := client.NewDaemon(c.Dir)
	d.Now = func() time.Time { return now }
	if value, err := d.Secret(ctx, "FOO"); err != nil || value != "the-foo-value" {
		t.Fatalf("a secret: %q %v", value, err)
	}

	// The machine sleeps. The secret still works, also after the five minutes in which the daemon reuses it.
	r.remote.sleep("sbx-s")
	for c.Reachable(ctx) {
		time.Sleep(20 * time.Millisecond)
	}
	for _, later := range []time.Duration{31 * time.Second, 6 * time.Minute} {
		now = now.Add(later)
		if value, err := d.Secret(ctx, "FOO"); err != nil || value != "the-foo-value" {
			t.Fatalf("a leased secret %s later: %q %v", later, value, err)
		}
	}

	// The lease ends with the grant, also while the machine sleeps.
	var file struct {
		Expires time.Time `json:"expires"`
	}
	data, _ := os.ReadFile(c.Dir + "/grant.json")
	_ = json.Unmarshal(data, &file)
	now = file.Expires
	if _, err := d.Secret(ctx, "FOO"); err == nil || errors.Is(err, client.ErrAway) {
		t.Fatalf("a secret after the end of the grant: %v", err)
	}
}

func TestAnMCPLeaseOutlivesTheRenewalOfTheClient(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	// The saved token ends in 20 minutes: the client would ask again at once, so the broker refreshes it first.
	set, _ := json.Marshal(map[string]any{"access_token": "lin_1", "refresh_token": "ref_1", "expires_at": time.Now().Add(20 * time.Minute)})
	_ = os.WriteFile(r.tokens, set, 0o600)
	if _, err := r.d.Start(ctx, StartRequest{Profile: "dev", Target: "sbx-r"}); err != nil {
		t.Fatal(err)
	}
	c := r.client(t, "sbx-r")
	lease, err := c.Token(ctx, "mcp:linear", "")
	if err != nil || lease.Token != "lin_2" || !lease.Lease || time.Until(lease.ExpiresAt) < 35*time.Minute {
		t.Fatalf("lease %v %v %v", lease.Token, lease.ExpiresAt, err)
	}
}
