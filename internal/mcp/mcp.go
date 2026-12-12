// Package mcp passes an MCP client's requests to a remote MCP server over Streamable HTTP. It adds the token, which
// the client never sees, and it applies the profile's filter of tools to each call and to each list of tools.
package mcp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path"
	"strings"
	"time"
)

// Decision is what the filter says about one tool.
type Decision int

const (
	Allow Decision = iota
	Ask
	Deny
)

func (d Decision) String() string { return [...]string{"allow", "ask", "deny"}[d] }

// Filter holds glob patterns of tool names. Deny wins over ask, and ask over allow. An empty allow list allows each
// tool that no other list names.
type Filter struct {
	Allow []string `json:"allow,omitempty"`
	Deny  []string `json:"deny,omitempty"`
	Ask   []string `json:"ask,omitempty"`
}

func (f Filter) Decide(tool string) Decision {
	switch {
	case match(f.Deny, tool):
		return Deny
	case match(f.Ask, tool):
		return Ask
	case len(f.Allow) == 0 || match(f.Allow, tool):
		return Allow
	}
	return Deny
}

func match(patterns []string, name string) bool {
	for _, pattern := range patterns {
		if ok, _ := path.Match(pattern, name); ok {
			return true
		}
	}
	return false
}

// Proxy is an http.Handler for one MCP server.
type Proxy struct {
	Upstream *url.URL
	Token    func(ctx context.Context) (string, error)
	Filter   Filter
	// Ask asks the person about one call. A nil Ask refuses each call that needs a prompt.
	Ask func(ctx context.Context, tool string) bool
	// Record hears each decision about a call, for the audit trail.
	Record func(tool string, decision Decision)
	HTTP   *http.Client
}

func New(upstream string, token func(context.Context) (string, error), filter Filter) (*Proxy, error) {
	u, err := url.Parse(upstream)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return nil, fmt.Errorf("mcp: bad server address %q", upstream)
	}
	return &Proxy{Upstream: u, Token: token, Filter: filter, HTTP: &http.Client{Timeout: 0}}, nil
}

// Headers that pass both ways. The proxy sets its own authorization.
var passed = []string{"Content-Type", "Accept", "Mcp-Session-Id", "Mcp-Protocol-Version", "Last-Event-Id"}

const maxBody = 8 << 20

func (p *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	var body []byte
	if r.Method == http.MethodPost {
		var err error
		body, err = io.ReadAll(io.LimitReader(r.Body, maxBody+1))
		if err != nil || len(body) > maxBody {
			http.Error(w, "The request is too large.", http.StatusRequestEntityTooLarge)
			return
		}
		if refusal := p.check(r.Context(), body); refusal != nil {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(refusal)
			return
		}
	}
	token, err := p.Token(r.Context())
	if err != nil {
		http.Error(w, "The broker has no token for this server: "+err.Error(), http.StatusBadGateway)
		return
	}
	req, err := http.NewRequestWithContext(r.Context(), r.Method, p.Upstream.String(), bytes.NewReader(body))
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	for _, name := range passed {
		if value := r.Header.Get(name); value != "" {
			req.Header.Set(name, value)
		}
	}
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := p.HTTP.Do(req)
	if err != nil {
		http.Error(w, "The MCP server is not reachable.", http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	for _, name := range passed {
		if value := resp.Header.Get(name); value != "" {
			w.Header().Set(name, value)
		}
	}
	contentType := resp.Header.Get("Content-Type")
	switch {
	case strings.HasPrefix(contentType, "text/event-stream"):
		w.WriteHeader(resp.StatusCode)
		p.stream(w, resp.Body)
	case strings.HasPrefix(contentType, "application/json"):
		data, _ := io.ReadAll(io.LimitReader(resp.Body, maxBody))
		data = p.filterMessage(data)
		w.Header().Set("Content-Length", fmt.Sprint(len(data)))
		w.WriteHeader(resp.StatusCode)
		_, _ = w.Write(data)
	default:
		w.WriteHeader(resp.StatusCode)
		_, _ = io.Copy(w, resp.Body)
	}
}

type message struct {
	JSONRPC string          `json:"jsonrpc,omitempty"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method,omitempty"`
	Params  json.RawMessage `json:"params,omitempty"`
	Result  json.RawMessage `json:"result,omitempty"`
}

// check refuses a tool call that the filter denies, or that the person does not approve. It returns the answer to
// send instead, or nil to pass the request on.
func (p *Proxy) check(ctx context.Context, body []byte) []byte {
	trimmed := bytes.TrimSpace(body)
	var messages []message
	batch := len(trimmed) > 0 && trimmed[0] == '['
	if batch {
		if json.Unmarshal(trimmed, &messages) != nil {
			return nil
		}
	} else {
		var one message
		if json.Unmarshal(trimmed, &one) != nil {
			return nil
		}
		messages = []message{one}
	}
	var refused []message
	for _, m := range messages {
		if m.Method != "tools/call" {
			continue
		}
		var params struct {
			Name string `json:"name"`
		}
		_ = json.Unmarshal(m.Params, &params)
		decision := p.Filter.Decide(params.Name)
		if decision == Ask {
			if p.Ask != nil && p.Ask(ctx, params.Name) {
				decision = Allow
			} else {
				decision = Deny
			}
		}
		if p.Record != nil {
			p.Record(params.Name, decision)
		}
		if decision == Deny {
			refused = append(refused, toolError(m.ID, fmt.Sprintf("Munito Broker: the grant does not allow the tool %s.", params.Name)))
		}
	}
	if len(refused) == 0 {
		return nil
	}
	if !batch {
		data, _ := json.Marshal(refused[0])
		return data
	}
	// One refused call refuses the whole batch, so no call of it reaches the server half done.
	answers := make([]message, 0, len(messages))
	for _, m := range messages {
		if len(m.ID) > 0 && m.Method != "" {
			answers = append(answers, toolError(m.ID, "Munito Broker: the batch holds a tool call that the grant does not allow."))
		}
	}
	data, _ := json.Marshal(answers)
	return data
}

// An error inside the result reaches the agent as a failed tool call, which it can read and act on.
func toolError(id json.RawMessage, text string) message {
	result, _ := json.Marshal(map[string]any{"content": []map[string]string{{"type": "text", "text": text}}, "isError": true})
	return message{JSONRPC: "2.0", ID: id, Result: result}
}

// filterMessage removes the tools that the filter denies from a list of tools. Other messages pass as they are.
func (p *Proxy) filterMessage(data []byte) []byte {
	var m map[string]json.RawMessage
	if json.Unmarshal(data, &m) != nil || m["result"] == nil {
		return data
	}
	var result map[string]json.RawMessage
	if json.Unmarshal(m["result"], &result) != nil || result["tools"] == nil {
		return data
	}
	var tools []map[string]json.RawMessage
	if json.Unmarshal(result["tools"], &tools) != nil {
		return data
	}
	kept := make([]map[string]json.RawMessage, 0, len(tools))
	for _, tool := range tools {
		var name string
		_ = json.Unmarshal(tool["name"], &name)
		if p.Filter.Decide(name) != Deny {
			kept = append(kept, tool)
		}
	}
	result["tools"], _ = json.Marshal(kept)
	m["result"], _ = json.Marshal(result)
	out, err := json.Marshal(m)
	if err != nil {
		return data
	}
	return out
}

// stream passes a stream of server-sent events, and filters the data of each event.
func (p *Proxy) stream(w http.ResponseWriter, body io.Reader) {
	flusher, _ := w.(http.Flusher)
	reader := bufio.NewReaderSize(body, 64<<10)
	for {
		line, err := reader.ReadBytes('\n')
		if len(line) > 0 {
			if data, ok := bytes.CutPrefix(line, []byte("data:")); ok {
				payload := bytes.TrimSpace(data)
				line = append(append([]byte("data: "), p.filterMessage(payload)...), '\n')
			}
			if _, werr := w.Write(line); werr != nil {
				return
			}
			if len(bytes.TrimSpace(line)) == 0 && flusher != nil {
				flusher.Flush()
			}
		}
		if err != nil {
			if flusher != nil {
				flusher.Flush()
			}
			return
		}
	}
}

// Timeout is how long the person has to answer a prompt about a tool call.
const Timeout = 60 * time.Second
