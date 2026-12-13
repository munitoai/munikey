package client

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"mime"
	"net/http"
	"strings"
	"sync"
)

// MCPStdio serves one MCP server of the grant over stdio, for each MCP client that starts a command. It sends each
// message from in to the daemon through its socket, which needs no password, and writes each answer to out as one line.
func MCPStdio(ctx context.Context, local *Local, server string, in io.Reader, out io.Writer) error {
	b := &bridge{local: local, url: "http://munikey-client/v1/mcp/" + server, out: out}
	scanner := bufio.NewScanner(in)
	scanner.Buffer(make([]byte, 64<<10), maxMessage)
	var wg sync.WaitGroup
	for scanner.Scan() {
		line := bytes.TrimSpace(scanner.Bytes())
		if len(line) == 0 {
			continue
		}
		message := append([]byte(nil), line...)
		var head struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
		}
		_ = json.Unmarshal(message, &head)
		// The session starts with initialize, so each other message waits for its answer.
		if head.Method == "initialize" {
			b.send(ctx, message, head.ID)
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			b.send(ctx, message, head.ID)
		}()
	}
	wg.Wait()
	return scanner.Err()
}

const maxMessage = 8 << 20

type bridge struct {
	local *Local
	url   string

	mu      sync.Mutex
	out     io.Writer
	session string
}

// write writes one message as one line. A stream can split a message over lines, so write compacts it.
func (b *bridge) write(message []byte) {
	var line bytes.Buffer
	if json.Compact(&line, message) != nil {
		line.Reset()
		line.Write(bytes.ReplaceAll(bytes.TrimSpace(message), []byte("\n"), []byte(" ")))
	}
	line.WriteByte('\n')
	b.mu.Lock()
	defer b.mu.Unlock()
	_, _ = b.out.Write(line.Bytes())
}

func (b *bridge) send(ctx context.Context, message []byte, id json.RawMessage) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, b.url, bytes.NewReader(message))
	if err != nil {
		b.fail(id, err.Error())
		return
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	b.mu.Lock()
	if b.session != "" {
		req.Header.Set("Mcp-Session-Id", b.session)
	}
	b.mu.Unlock()
	resp, err := b.local.HTTP.Do(req)
	if err != nil {
		b.fail(id, "the daemon of munikey-client: "+err.Error())
		return
	}
	defer resp.Body.Close()
	if session := resp.Header.Get("Mcp-Session-Id"); session != "" {
		b.mu.Lock()
		b.session = session
		b.mu.Unlock()
	}
	if resp.StatusCode >= 300 {
		text, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		b.fail(id, fmt.Sprintf("%s: %s", resp.Status, strings.TrimSpace(string(text))))
		return
	}
	kind, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	switch kind {
	case "text/event-stream":
		b.events(resp.Body)
	case "application/json":
		body, err := io.ReadAll(io.LimitReader(resp.Body, maxMessage))
		if err == nil && len(bytes.TrimSpace(body)) > 0 {
			b.write(body)
		}
	}
}

// events writes the data of each event of a stream as one message.
func (b *bridge) events(body io.Reader) {
	scanner := bufio.NewScanner(body)
	scanner.Buffer(make([]byte, 64<<10), maxMessage)
	var data []string
	for scanner.Scan() {
		line := scanner.Text()
		switch {
		case line == "":
			if len(data) > 0 {
				b.write([]byte(strings.Join(data, "\n")))
				data = nil
			}
		case strings.HasPrefix(line, "data:"):
			data = append(data, strings.TrimPrefix(strings.TrimPrefix(line, "data:"), " "))
		}
	}
	if len(data) > 0 {
		b.write([]byte(strings.Join(data, "\n")))
	}
}

// fail answers a request that did not reach its server. A notification has no ID, so it gets no answer.
func (b *bridge) fail(id json.RawMessage, text string) {
	if len(id) == 0 || string(id) == "null" {
		return
	}
	answer, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      id,
		"error":   map[string]any{"code": -32000, "message": "munikey: " + text},
	})
	b.write(answer)
}
