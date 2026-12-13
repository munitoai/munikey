package broker

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRedactKeepsOnlyTheSandboxID(t *testing.T) {
	const user = "sbh_01abc.1797200435.iim0CV1oyx-qN3f5_yC4UWP"
	for in, want := range map[string]string{
		user + "@ssh.munito.run": "sbx_01abc",
		user:                     "sbx_01abc",
		"ssh " + user + "@ssh.munito.run: exit status 255": "ssh sbx_01abc: exit status 255",
		"dev@example.com": "dev@example.com",
		"sbh_01abc":       "sbh_01abc",
		AllTargets:        AllTargets,
	} {
		if got := Redact(in); got != want {
			t.Errorf("Redact(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestASandboxCredentialNeverLeavesTheBroker(t *testing.T) {
	r := newRig(t)
	const mac = "iim0CV1oyxqN3f5yC4UWP"
	view, err := r.d.Start(context.Background(), StartRequest{Profile: "dev", Target: "sbh_01abc.1797200435." + mac + "@ssh.munito.run"})
	if err != nil {
		t.Fatal(err)
	}
	if view.Target != "sbx_01abc" || len(view.Attachments) != 1 || view.Attachments[0].Target != "sbx_01abc" {
		t.Fatalf("view %+v", view)
	}
	if question := r.approve.seen[0]; strings.Contains(question, mac) || !strings.Contains(question, "sbx_01abc") {
		t.Fatalf("question %q", question)
	}
	if n := r.d.Detach("sbx_01abc"); n != 1 {
		t.Fatalf("detached %d", n)
	}
	audit, err := os.ReadFile(filepath.Join(r.d.Home, "audit.jsonl"))
	if err != nil || strings.Contains(string(audit), mac) || !strings.Contains(string(audit), "sbx_01abc") {
		t.Fatalf("audit %s %v", audit, err)
	}
}
