package broker

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/munitoai/munikey/internal/config"
)

// control is the app's view of the daemon: HTTP over the control socket.
func control(t *testing.T, home string) *http.Client {
	t.Helper()
	sock := ControlSocket(home)
	return &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "unix", sock)
	}}}
}

func do(t *testing.T, c *http.Client, method, path string, body any, out any) int {
	t.Helper()
	var payload bytes.Buffer
	if body != nil {
		_ = json.NewEncoder(&payload).Encode(body)
	}
	req, _ := http.NewRequest(method, "http://munikey"+path, &payload)
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if out != nil {
		_ = json.NewDecoder(resp.Body).Decode(out)
	}
	return resp.StatusCode
}

func serveRig(t *testing.T) (*rig, *http.Client) {
	t.Helper()
	r := newRig(t)
	fallback := &answers{yes: false}
	hub := &Hub{Fallback: fallback}
	r.d.Approver, r.d.Hub, r.d.Version = hub, hub, "test"
	r.approve = fallback
	ctx, stop := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		if err := r.d.Serve(ctx); err != nil {
			t.Errorf("serve: %v", err)
		}
	}()
	t.Cleanup(func() { stop(); <-done })
	c := control(t, r.d.Home)
	for range 100 {
		if resp, err := c.Get("http://munikey/v1/health"); err == nil {
			_ = resp.Body.Close()
			return r, c
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("the control socket never answered")
	return nil, nil
}

// events reads the event stream of the app, one event at a time.
func events(t *testing.T, c *http.Client) (<-chan HubEvent, func()) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://munikey/v1/events", nil)
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	if resp.Header.Get("Content-Type") != "text/event-stream" {
		t.Fatalf("content type %q", resp.Header.Get("Content-Type"))
	}
	ch := make(chan HubEvent, 16)
	go func() {
		defer close(ch)
		scanner := bufio.NewScanner(resp.Body)
		for scanner.Scan() {
			if data, ok := strings.CutPrefix(scanner.Text(), "data: "); ok {
				var e HubEvent
				if json.Unmarshal([]byte(data), &e) == nil {
					ch <- e
				}
			}
		}
	}()
	return ch, func() { cancel(); _ = resp.Body.Close() }
}

func next(t *testing.T, ch <-chan HubEvent, kind string) HubEvent {
	t.Helper()
	deadline := time.After(10 * time.Second)
	for {
		select {
		case e, ok := <-ch:
			if !ok {
				t.Fatalf("the stream ended before a %s event", kind)
			}
			if e.Type == kind {
				return e
			}
		case <-deadline:
			t.Fatalf("no %s event", kind)
		}
	}
}

func TestTheAppGetsEachQuestionWithItsDetailsAndItsAnswerStartsTheGrant(t *testing.T) {
	r, c := serveRig(t)
	stream, stop := events(t, c)
	defer stop()
	next(t, stream, EventGrants)
	var status StatusView
	do(t, c, http.MethodGet, "/v1/status", nil, &status)
	if !status.App || status.Version != "test" || status.ConfigError != "" {
		t.Fatalf("status %+v", status)
	}

	started := make(chan GrantView, 1)
	go func() {
		var view GrantView
		if code := do(t, c, http.MethodPost, "/v1/grants", StartRequest{Profile: "dev", Target: "sbx-app", For: "2h"}, &view); code == http.StatusOK {
			started <- view
		}
		close(started)
	}()
	question := next(t, stream, EventApproval).Approval
	if question.Kind != KindGrant || question.Profile != "dev" || question.Target != "sbx-app" || question.Seconds != 7200 || question.All {
		t.Fatalf("question %+v", question)
	}
	kinds := []string{}
	for _, s := range question.Services {
		kinds = append(kinds, s.Kind)
	}
	if strings.Join(kinds, ",") != "github,mcp,secrets" || question.Services[1].Name != "linear" || question.Services[0].Detail != "acme/app" ||
		!strings.Contains(strings.Join(question.Services[0].Rights, ","), "contents: write") {
		t.Fatalf("services %+v", question.Services)
	}
	if time.Until(question.Expires) < 50*time.Second {
		t.Fatalf("expires %v", question.Expires)
	}
	if code := do(t, c, http.MethodPost, "/v1/approvals/"+question.ID, map[string]bool{"approved": true}, nil); code != http.StatusNoContent {
		t.Fatalf("answer: %d", code)
	}
	next(t, stream, EventApprovalClosed)
	view, ok := <-started
	if !ok || view.Target != "sbx-app" {
		t.Fatal("the approved grant did not start")
	}
	next(t, stream, EventGrants)
	if r.approve.count() != 0 {
		t.Fatal("the dialog asked although the app listened")
	}
	if code := do(t, c, http.MethodPost, "/v1/approvals/"+question.ID, map[string]bool{"approved": true}, nil); code != http.StatusNotFound {
		t.Fatalf("a second answer: %d", code)
	}

	var profiles []ProfileView
	do(t, c, http.MethodGet, "/v1/profiles", nil, &profiles)
	if len(profiles) != 3 || profiles[0].Name != "dev" || profiles[0].MaxSeconds != 86400 || profiles[1].DefaultSeconds != 7200 ||
		profiles[2].Services[len(profiles[2].Services)-1].Kind != "egress" {
		t.Fatalf("profiles %+v", profiles)
	}
	var audit []Event
	do(t, c, http.MethodGet, "/v1/audit?n=3", nil, &audit)
	if len(audit) == 0 || len(audit) > 3 {
		t.Fatalf("audit %+v", audit)
	}
}

func TestADeniedAnswerStartsNothingAndWithNoAppTheDialogAsks(t *testing.T) {
	r, c := serveRig(t)
	stream, stop := events(t, c)
	next(t, stream, EventGrants)
	result := make(chan int, 1)
	go func() {
		result <- do(t, c, http.MethodPost, "/v1/grants", StartRequest{Profile: "ops", All: true}, nil)
	}()
	question := next(t, stream, EventApproval).Approval
	if !question.All || question.Target != AllTargets {
		t.Fatalf("question %+v", question)
	}
	do(t, c, http.MethodPost, "/v1/approvals/"+question.ID, map[string]bool{"approved": false}, nil)
	if code := <-result; code != http.StatusBadRequest {
		t.Fatalf("a denied grant answered %d", code)
	}
	stop()
	for range 100 {
		if !r.d.Hub.Listening() {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	var problem map[string]string
	if code := do(t, c, http.MethodPost, "/v1/grants", StartRequest{Profile: "ops", All: true}, &problem); code != http.StatusBadRequest {
		t.Fatalf("got %d", code)
	}
	if r.approve.count() != 1 || !strings.Contains(problem["error"], "not approved") {
		t.Fatalf("the dialog asked %d times: %v", r.approve.count(), problem)
	}
	if len(r.d.List()) != 0 {
		t.Fatal(fmt.Sprint("a grant started: ", r.d.List()))
	}
}

func TestALengthReadsAsAPersonWritesIt(t *testing.T) {
	cases := map[time.Duration]string{8 * time.Hour: "8h", 90 * time.Minute: "1h30m", 45 * time.Minute: "45m",
		90 * time.Second: "1m30s", 1500 * time.Millisecond: "2s", 0: "0s", 24 * time.Hour: "24h"}
	for d, want := range cases {
		if got := Short(d); got != want {
			t.Errorf("%s: got %q, want %q", d, got, want)
		}
	}
}

func TestTheAppStopsAServiceOnlyWhenNoGrantIsOpen(t *testing.T) {
	r, c := serveRig(t)
	var status StatusView
	do(t, c, http.MethodGet, "/v1/status", nil, &status)
	if status.Executable == "" {
		t.Fatal("the status names no executable")
	}
	if _, err := r.d.Start(context.Background(), StartRequest{Profile: "ops", Target: "sbx-q", Approved: true}); err != nil {
		t.Fatal(err)
	}
	if code := do(t, c, http.MethodPost, "/v1/quit", nil, nil); code != http.StatusConflict {
		t.Fatalf("a quit with an open grant: %d", code)
	}
	for _, g := range r.d.List() {
		_ = r.d.Revoke(g.ID)
	}
	if code := do(t, c, http.MethodPost, "/v1/quit", nil, nil); code != http.StatusAccepted {
		t.Fatalf("a quit: %d", code)
	}
	for range 100 {
		if _, err := c.Get("http://munikey/v1/health"); err != nil {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("the service still answers")
}

func TestTheAppEditsProfilesThroughTheService(t *testing.T) {
	r, c := serveRig(t)
	var file ProfileFile
	do(t, c, http.MethodGet, "/v1/profiles/edit", nil, &file)
	if !file.Exists || len(file.Profiles) != 3 {
		t.Fatalf("profiles %+v", file)
	}
	ops := file.Profiles[1]
	ops.MaxGrant = "1h"
	if code := do(t, c, http.MethodPut, "/v1/profiles/edit/ops", ops, &file); code != http.StatusOK {
		t.Fatalf("an edit: %d", code)
	}
	if profiles, _ := r.d.Profiles(); profiles[1].MaxSeconds != 3600 {
		t.Fatalf("after the edit: %+v", profiles[1])
	}
	if code := do(t, c, http.MethodPost, "/v1/profiles/edit", config.ProfileEdit{Name: "empty"}, nil); code != http.StatusBadRequest {
		t.Fatalf("a profile that gives nothing: %d", code)
	}
	if code := do(t, c, http.MethodDelete, "/v1/profiles/edit/ops", nil, nil); code != http.StatusOK {
		t.Fatalf("a delete: %d", code)
	}
	if profiles, _ := r.d.Profiles(); len(profiles) != 2 {
		t.Fatalf("after the delete: %+v", profiles)
	}
}
