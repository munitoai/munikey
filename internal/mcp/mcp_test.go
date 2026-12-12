package mcp

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestTheFilterLetsDenyWinOverAskAndAskOverAllow(t *testing.T) {
	f := Filter{Allow: []string{"list_*", "get_issue", "delete_issue"}, Deny: []string{"delete_*"}, Ask: []string{"get_*"}}
	cases := map[string]Decision{"list_issues": Allow, "get_issue": Ask, "delete_issue": Deny, "create_issue": Deny}
	for tool, want := range cases {
		if got := f.Decide(tool); got != want {
			t.Errorf("%s: %s, want %s", tool, got, want)
		}
	}
	if (Filter{Deny: []string{"delete_*"}}).Decide("create_issue") != Allow {
		t.Error("an empty allow list must allow")
	}
}

const toolsList = `{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"list_issues"},{"name":"delete_issue"},{"name":"create_comment"}]}}`

func upstream(t *testing.T, calls *atomic.Int32) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.Header.Get("Authorization") != "Bearer server-token" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("Mcp-Session-Id", "session-1")
		body, _ := io.ReadAll(r.Body)
		switch {
		case strings.Contains(string(body), `"tools/list"`) && r.Header.Get("Accept") == "text/event-stream":
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = io.WriteString(w, "event: message\ndata: "+toolsList+"\n\n")
		case strings.Contains(string(body), `"tools/list"`):
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, toolsList)
		default:
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":2,"result":{"content":[{"type":"text","text":"done"}]}}`)
		}
	}))
}

func TestTheProxyAddsTheTokenAndHidesAndRefusesDeniedTools(t *testing.T) {
	var calls atomic.Int32
	server := upstream(t, &calls)
	defer server.Close()
	p, err := New(server.URL, func(context.Context) (string, error) { return "server-token", nil }, Filter{Deny: []string{"delete_*"}, Ask: []string{"create_*"}})
	if err != nil {
		t.Fatal(err)
	}
	var asked []string
	var recorded []string
	p.Ask = func(_ context.Context, tool string) bool { asked = append(asked, tool); return false }
	p.Record = func(tool string, d Decision) { recorded = append(recorded, tool+"="+d.String()) }
	front := httptest.NewServer(p)
	defer front.Close()

	post := func(body, accept string) (*http.Response, string) {
		req, _ := http.NewRequest(http.MethodPost, front.URL, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", accept)
		req.Header.Set("Authorization", "Bearer from-the-sandbox")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		data, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		return resp, string(data)
	}

	for _, accept := range []string{"application/json", "text/event-stream"} {
		resp, body := post(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`, accept)
		if resp.Header.Get("Mcp-Session-Id") != "session-1" || strings.Contains(body, "delete_issue") || !strings.Contains(body, "list_issues") {
			t.Fatalf("%s: %d %q", accept, resp.StatusCode, body)
		}
	}
	before := calls.Load()
	_, body := post(`{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"delete_issue","arguments":{}}}`, "application/json")
	var answer struct {
		ID     int `json:"id"`
		Result struct {
			IsError bool `json:"isError"`
		} `json:"result"`
	}
	_ = json.Unmarshal([]byte(body), &answer)
	if answer.ID != 7 || !answer.Result.IsError || calls.Load() != before {
		t.Fatalf("a denied call: %q, upstream calls %d -> %d", body, before, calls.Load())
	}
	_, body = post(`{"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"create_comment"}}`, "application/json")
	if !strings.Contains(body, `"isError":true`) || len(asked) != 1 || calls.Load() != before {
		t.Fatalf("a refused prompt: %q asked %v", body, asked)
	}
	p.Ask = func(context.Context, string) bool { return true }
	_, body = post(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"create_comment"}}`, "application/json")
	if !strings.Contains(body, "done") || calls.Load() != before+1 {
		t.Fatalf("an approved prompt: %q", body)
	}
	_, body = post(`[{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"list_issues"}},{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"delete_issue"}}]`, "application/json")
	if strings.Count(body, `"isError":true`) != 2 || calls.Load() != before+1 {
		t.Fatalf("a batch with a denied call: %q", body)
	}
	if strings.Join(recorded, " ") != "delete_issue=deny create_comment=deny create_comment=allow list_issues=allow delete_issue=deny" {
		t.Fatalf("recorded %v", recorded)
	}
}
