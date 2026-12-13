package client

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// wired is one MCP server that Wire added to the configuration of one agent.
type wired struct {
	Agent  string `json:"agent"`
	Server string `json:"server"`
}

const wiredName = "wired.json"

// Wire adds the MCP servers of the grant to each agent of the sandbox user that it finds: Claude Code, Codex, Cursor
// and Gemini CLI. Each entry starts `munikey-client mcp NAME`, which needs no password. Wire adds an entry only where
// the agent has no server of that name, and it records each entry that it added, so Unwire removes only those.
func Wire(ctx context.Context, dir, client string, servers []string, out io.Writer) error {
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	done := loadWired(dir)
	var errs []error
	for _, server := range servers {
		for _, agent := range agents(home) {
			if !agent.present() || contains(done, wired{agent.name, server}) {
				continue
			}
			added, err := agent.add(ctx, server, client)
			switch {
			case err != nil:
				errs = append(errs, fmt.Errorf("%s: %w", agent.name, err))
			case added:
				done = append(done, wired{agent.name, server})
				fmt.Fprintf(out, "munikey-client: %s gets the MCP server %s\n", agent.name, server)
			default:
				fmt.Fprintf(out, "munikey-client: %s has its own MCP server %s, so it stays\n", agent.name, server)
			}
		}
	}
	if err := saveWired(dir, done); err != nil {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

// Unwire removes each MCP server that Wire added.
func Unwire(ctx context.Context, dir, client string, out io.Writer) error {
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	var errs []error
	var left []wired
	for _, w := range loadWired(dir) {
		for _, agent := range agents(home) {
			if agent.name != w.Agent {
				continue
			}
			if err := agent.remove(ctx, w.Server, client); err != nil {
				errs = append(errs, fmt.Errorf("%s: %w", agent.name, err))
				left = append(left, w)
				continue
			}
			fmt.Fprintf(out, "munikey-client: %s no longer has the MCP server %s\n", agent.name, w.Server)
		}
	}
	if err := saveWired(dir, left); err != nil {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

type agent struct {
	name    string
	present func() bool
	add     func(ctx context.Context, server, client string) (bool, error)
	remove  func(ctx context.Context, server, client string) error
}

func agents(home string) []agent {
	codex := filepath.Join(home, ".codex", "config.toml")
	cursor := filepath.Join(home, ".cursor", "mcp.json")
	gemini := filepath.Join(home, ".gemini", "settings.json")
	return []agent{
		{
			name:    "Claude Code",
			present: func() bool { return claudeBinary(home) != "" },
			add: func(ctx context.Context, server, client string) (bool, error) {
				claude := claudeBinary(home)
				if exec.CommandContext(ctx, claude, "mcp", "get", server).Run() == nil {
					return false, nil
				}
				out, err := exec.CommandContext(ctx, claude, "mcp", "add", "--scope", "user", server, "--", client, "mcp", server).CombinedOutput()
				if err != nil {
					return false, fmt.Errorf("%w: %s", err, strings.TrimSpace(string(out)))
				}
				return true, nil
			},
			remove: func(ctx context.Context, server, _ string) error {
				out, err := exec.CommandContext(ctx, claudeBinary(home), "mcp", "remove", "--scope", "user", server).CombinedOutput()
				if err != nil && !strings.Contains(string(out), "No ") {
					return fmt.Errorf("%w: %s", err, strings.TrimSpace(string(out)))
				}
				return nil
			},
		},
		{
			name:    "Codex",
			present: func() bool { return exists(filepath.Dir(codex)) || onPath(home, "codex") != "" },
			add:     func(_ context.Context, server, client string) (bool, error) { return addCodex(codex, server, client) },
			remove:  func(_ context.Context, server, _ string) error { return removeCodex(codex, server) },
		},
		{
			name:    "Cursor",
			present: func() bool { return exists(filepath.Dir(cursor)) },
			add:     func(_ context.Context, server, client string) (bool, error) { return addJSON(cursor, server, client) },
			remove:  func(_ context.Context, server, client string) error { return removeJSON(cursor, server, client) },
		},
		{
			name:    "Gemini CLI",
			present: func() bool { return exists(filepath.Dir(gemini)) },
			add:     func(_ context.Context, server, client string) (bool, error) { return addJSON(gemini, server, client) },
			remove:  func(_ context.Context, server, client string) error { return removeJSON(gemini, server, client) },
		},
	}
}

// claudeBinary finds Claude Code, also where its installers put it outside the PATH of a non-interactive shell.
func claudeBinary(home string) string { return onPath(home, "claude") }

func onPath(home, name string) string {
	if path, err := exec.LookPath(name); err == nil {
		return path
	}
	for _, dir := range []string{".local/bin", ".claude/local", ".npm-global/bin", ".bun/bin", ".volta/bin"} {
		if path := filepath.Join(home, dir, name); executable(path) {
			return path
		}
	}
	for _, dir := range []string{"/usr/local/bin", "/opt/homebrew/bin"} {
		if path := filepath.Join(dir, name); executable(path) {
			return path
		}
	}
	return ""
}

func codexBlock(server, client string) string {
	return fmt.Sprintf("\n# munikey: begin %[1]s\n[mcp_servers.%[1]s]\ncommand = %[2]q\nargs = [\"mcp\", %[1]q]\n# munikey: end %[1]s\n", server, client)
}

// addCodex appends a table to ~/.codex/config.toml, so the rest of the file keeps its text and its comments.
func addCodex(path, server, client string) (bool, error) {
	data, err := os.ReadFile(path)
	if err != nil && !os.IsNotExist(err) {
		return false, err
	}
	if bytes.Contains(data, []byte("[mcp_servers."+server+"]")) || bytes.Contains(data, []byte("[mcp_servers.\""+server+"\"]")) {
		return false, nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return false, err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return false, err
	}
	defer f.Close()
	_, err = f.WriteString(codexBlock(server, client))
	return err == nil, err
}

func removeCodex(path, server string) error {
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	begin, end := "\n# munikey: begin "+server+"\n", "# munikey: end "+server+"\n"
	i := strings.Index(string(data), begin)
	if i < 0 {
		return nil
	}
	j := strings.Index(string(data[i:]), end)
	if j < 0 {
		return nil
	}
	return writeFile(path, append(append([]byte{}, data[:i]...), data[i+j+len(end):]...), 0o600)
}

// addJSON adds the server to the mcpServers object of a JSON file of an agent, and keeps each other key.
func addJSON(path, server, client string) (bool, error) {
	doc, servers, err := readServers(path)
	if err != nil {
		return false, err
	}
	if _, ok := servers[server]; ok {
		return false, nil
	}
	entry, _ := json.Marshal(map[string]any{"command": client, "args": []string{"mcp", server}})
	servers[server] = entry
	return true, writeServers(path, doc, servers)
}

func removeJSON(path, server, client string) error {
	doc, servers, err := readServers(path)
	if err != nil || servers == nil {
		return err
	}
	var entry struct {
		Command string `json:"command"`
	}
	if raw, ok := servers[server]; !ok || json.Unmarshal(raw, &entry) != nil || entry.Command != client {
		return nil
	}
	delete(servers, server)
	return writeServers(path, doc, servers)
}

func readServers(path string) (map[string]json.RawMessage, map[string]json.RawMessage, error) {
	doc, servers := map[string]json.RawMessage{}, map[string]json.RawMessage{}
	data, err := os.ReadFile(path)
	if err != nil && !os.IsNotExist(err) {
		return nil, nil, err
	}
	if len(bytes.TrimSpace(data)) > 0 {
		if err := json.Unmarshal(data, &doc); err != nil {
			return nil, nil, fmt.Errorf("%s is not JSON that Munikey can change: %w", path, err)
		}
	}
	if raw, ok := doc["mcpServers"]; ok {
		if err := json.Unmarshal(raw, &servers); err != nil {
			return nil, nil, fmt.Errorf("%s: mcpServers is not an object: %w", path, err)
		}
	}
	return doc, servers, nil
}

func writeServers(path string, doc, servers map[string]json.RawMessage) error {
	raw, _ := json.Marshal(servers)
	doc["mcpServers"] = raw
	data, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	return writeFile(path, append(data, '\n'), 0o600)
}

func loadWired(dir string) []wired {
	var list []wired
	data, err := os.ReadFile(filepath.Join(dir, wiredName))
	if err == nil {
		_ = json.Unmarshal(data, &list)
	}
	return list
}

func saveWired(dir string, list []wired) error {
	if len(list) == 0 {
		err := os.Remove(filepath.Join(dir, wiredName))
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	data, _ := json.Marshal(list)
	return writeFile(filepath.Join(dir, wiredName), data, 0o600)
}

func contains(list []wired, w wired) bool {
	for _, item := range list {
		if item == w {
			return true
		}
	}
	return false
}

func exists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

func executable(path string) bool {
	info, err := os.Stat(path)
	return err == nil && !info.IsDir() && info.Mode()&0o111 != 0
}

// WireTimeout bounds the commands of the agents, which can be slow to start.
const WireTimeout = 60 * time.Second
