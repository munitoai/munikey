// Package broker is the program on the person's machine. It starts grants after one approval, attaches them to
// sandboxes over SSH, answers the sandbox clients, and keeps the audit trail.
package broker

import (
	"context"
	"crypto/rand"
	"encoding/base32"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/munitoai/munikey/internal/config"
)

// AllTargets is the target of a grant for all sandboxes.
const AllTargets = "*"

// Daemon holds the grants. The control socket, which only the person's account can open, is its one way in.
type Daemon struct {
	Home       string
	ConfigPath string
	Remote     Remote
	Approver   Approver
	// Hub, when set, streams events to the app and takes its answers. It is also the Approver then.
	Hub      *Hub
	Version  string
	Audit    *Audit
	Services *Services
	// ClientBinary returns the sandbox client for a Linux architecture, amd64 or arm64.
	ClientBinary func(cfg *config.Config, arch string) (string, error)
	// Connector runs munikey connect.
	Connector *Connector
	// SSHAccess, when set, renews the SSH user of a Munito sandbox before it ends, and opens a bare sandbox ID.
	SSHAccess SSHAccess
	Now       func() time.Time

	mu     sync.Mutex
	grants map[string]*grant
	quit   context.CancelFunc
	editMu sync.Mutex
}

func (d *Daemon) init() {
	if d.grants == nil {
		d.grants = map[string]*grant{}
	}
	if d.Now == nil {
		d.Now = time.Now
	}
	if d.Services == nil {
		d.Services = NewServices()
	}
	if d.ClientBinary == nil {
		d.ClientBinary = FindClientBinary
	}
	if d.Connector == nil {
		d.Connector = NewConnector(d.Home, d.ConfigPath)
	}
	if d.Connector.OnChange == nil {
		d.Connector.OnChange = func() { d.Hub.Publish(HubEvent{Type: EventConnections}) }
	}
}

// ControlSocket is where the command line reaches the daemon.
func ControlSocket(home string) string { return filepath.Join(home, "control.sock") }

// Serve answers the control socket until ctx ends, then ends each grant.
func (d *Daemon) Serve(ctx context.Context) error {
	d.init()
	if err := os.MkdirAll(filepath.Join(d.Home, "s"), 0o700); err != nil {
		return err
	}
	if err := os.Chmod(d.Home, 0o700); err != nil {
		return err
	}
	sock := ControlSocket(d.Home)
	if conn, err := net.Dial("unix", sock); err == nil {
		_ = conn.Close()
		return errors.New("Munikey already runs for this account")
	}
	_ = os.Remove(sock)
	listener, err := net.Listen("unix", sock)
	if err != nil {
		return err
	}
	if err := os.Chmod(sock, 0o600); err != nil {
		return err
	}
	ctx, quit := context.WithCancel(ctx)
	defer quit()
	d.mu.Lock()
	d.quit = quit
	d.mu.Unlock()
	server := &http.Server{Handler: d.controlHandler(), ReadHeaderTimeout: 10 * time.Second}
	go func() {
		<-ctx.Done()
		shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = server.Shutdown(shutdown)
	}()
	err = server.Serve(listener)
	d.endAll("the Munikey service stopped")
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

// StartRequest asks for a grant.
type StartRequest struct {
	Profile string `json:"profile"`
	Target  string `json:"target,omitempty"`
	All     bool   `json:"all,omitempty"`
	For     string `json:"for,omitempty"`
	// Approved says that the command line already asked the person in a terminal.
	Approved bool `json:"approved,omitempty"`
}

// AttachRequest attaches an open grant for all sandboxes to one more sandbox.
type AttachRequest struct {
	Target  string `json:"target"`
	Profile string `json:"profile,omitempty"`
}

// GrantView is what the command line shows of a grant.
type GrantView struct {
	ID          string           `json:"id"`
	Profile     string           `json:"profile"`
	Target      string           `json:"target"`
	Summary     string           `json:"summary"`
	Created     time.Time        `json:"created"`
	Expires     time.Time        `json:"expires"`
	Attachments []AttachmentView `json:"attachments"`
}

type AttachmentView struct {
	Target string `json:"target"`
	Status string `json:"status"`
}

func (d *Daemon) controlHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/health", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	})
	mux.HandleFunc("GET /v1/grants", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, d.List())
	})
	mux.HandleFunc("GET /v1/status", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, d.Status())
	})
	mux.HandleFunc("GET /v1/profiles", func(w http.ResponseWriter, r *http.Request) {
		profiles, err := d.Profiles()
		if err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		}
		writeJSON(w, http.StatusOK, profiles)
	})
	mux.HandleFunc("GET /v1/audit", func(w http.ResponseWriter, r *http.Request) {
		n, err := strconv.Atoi(r.URL.Query().Get("n"))
		if err != nil || n <= 0 {
			n = 200
		}
		writeJSON(w, http.StatusOK, d.Audit.Tail(min(n, 5000)))
	})
	mux.HandleFunc("GET /v1/events", d.events)
	mux.HandleFunc("POST /v1/approvals/{id}", func(w http.ResponseWriter, r *http.Request) {
		var answer struct {
			Approved bool `json:"approved"`
		}
		if !readJSON(w, r, &answer) {
			return
		}
		if d.Hub == nil {
			writeError(w, http.StatusNotFound, errors.New("this service takes no answers from an app"))
			return
		}
		if err := d.Hub.Answer(r.PathValue("id"), answer.Approved); err != nil {
			writeError(w, http.StatusNotFound, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("POST /v1/grants", func(w http.ResponseWriter, r *http.Request) {
		var req StartRequest
		if !readJSON(w, r, &req) {
			return
		}
		view, err := d.Start(r.Context(), req)
		if err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		}
		writeJSON(w, http.StatusOK, view)
	})
	mux.HandleFunc("DELETE /v1/grants/{id}", func(w http.ResponseWriter, r *http.Request) {
		if err := d.Revoke(r.PathValue("id")); err != nil {
			writeError(w, http.StatusNotFound, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("POST /v1/attach", func(w http.ResponseWriter, r *http.Request) {
		var req AttachRequest
		if !readJSON(w, r, &req) {
			return
		}
		view, err := d.AttachAll(r.Context(), req)
		if err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		}
		writeJSON(w, http.StatusOK, view)
	})
	// The app stops a service of another program before it starts its own. Stopping ends each grant, so the service
	// refuses while a grant is open, unless the request forces it.
	mux.HandleFunc("POST /v1/quit", func(w http.ResponseWriter, r *http.Request) {
		if open := len(d.List()); open > 0 && r.URL.Query().Get("force") != "1" {
			writeError(w, http.StatusConflict, fmt.Errorf("%d grants are open", open))
			return
		}
		d.mu.Lock()
		quit := d.quit
		d.mu.Unlock()
		w.WriteHeader(http.StatusAccepted)
		if quit != nil {
			go quit()
		}
	})
	mux.HandleFunc("POST /v1/connect", func(w http.ResponseWriter, r *http.Request) {
		var req ConnectRequest
		if !readJSON(w, r, &req) {
			return
		}
		view, err := d.Connector.Start(r.Context(), req)
		if err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		}
		writeJSON(w, http.StatusOK, view)
	})
	mux.HandleFunc("GET /v1/profiles/edit", func(w http.ResponseWriter, r *http.Request) {
		cfg, exists, err := config.LoadRaw(d.ConfigPath)
		if err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		}
		writeJSON(w, http.StatusOK, ProfileFile{Path: d.ConfigPath, Exists: exists, Profiles: cfg.Edits()})
	})
	mux.HandleFunc("POST /v1/profiles/edit", func(w http.ResponseWriter, r *http.Request) {
		var e config.ProfileEdit
		if readJSON(w, r, &e) {
			d.editProfiles(w, func(cfg *config.Config) error { return cfg.Apply("", e) })
		}
	})
	mux.HandleFunc("PUT /v1/profiles/edit/{name}", func(w http.ResponseWriter, r *http.Request) {
		var e config.ProfileEdit
		if readJSON(w, r, &e) {
			d.editProfiles(w, func(cfg *config.Config) error { return cfg.Apply(r.PathValue("name"), e) })
		}
	})
	mux.HandleFunc("DELETE /v1/profiles/edit/{name}", func(w http.ResponseWriter, r *http.Request) {
		d.editProfiles(w, func(cfg *config.Config) error {
			if _, ok := cfg.Profiles[r.PathValue("name")]; !ok {
				return refusal(fmt.Sprintf("no profile %q", r.PathValue("name")))
			}
			delete(cfg.Profiles, r.PathValue("name"))
			return nil
		})
	})
	// The app opens the file of the profiles. With no file, Munikey writes the profiles that apply now, so the file
	// shows them.
	mux.HandleFunc("POST /v1/profiles/file", func(w http.ResponseWriter, r *http.Request) {
		cfg, exists, err := config.LoadRaw(d.ConfigPath)
		if err == nil && !exists {
			err = cfg.Save(d.ConfigPath)
		}
		if err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"path": d.ConfigPath})
	})
	mux.HandleFunc("POST /v1/keys", func(w http.ResponseWriter, r *http.Request) {
		var req KeyRequest
		if !readJSON(w, r, &req) {
			return
		}
		view, err := d.Connector.AddKey(r.Context(), req)
		if err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		}
		writeJSON(w, http.StatusOK, view)
	})
	mux.HandleFunc("GET /v1/connect/{state}", func(w http.ResponseWriter, r *http.Request) {
		view, ok := d.Connector.Flow(r.PathValue("state"))
		if !ok {
			writeError(w, http.StatusNotFound, errors.New("no such flow"))
			return
		}
		writeJSON(w, http.StatusOK, view)
	})
	mux.HandleFunc("GET /v1/connections", func(w http.ResponseWriter, r *http.Request) {
		views, err := d.Connector.Connections()
		if err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		writeJSON(w, http.StatusOK, views)
	})
	mux.HandleFunc("POST /v1/connections/github/refresh", func(w http.ResponseWriter, r *http.Request) {
		if err := d.Connector.RefreshGitHub(r.Context()); err != nil {
			writeError(w, http.StatusBadGateway, err)
			return
		}
		views, err := d.Connector.Connections()
		if err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		writeJSON(w, http.StatusOK, views)
	})
	mux.HandleFunc("DELETE /v1/connections/{service}", func(w http.ResponseWriter, r *http.Request) {
		if err := d.Connector.Disconnect(r.Context(), r.PathValue("service")); err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("POST /v1/detach", func(w http.ResponseWriter, r *http.Request) {
		var req AttachRequest
		if !readJSON(w, r, &req) {
			return
		}
		if n := d.Detach(req.Target); n == 0 {
			writeError(w, http.StatusNotFound, fmt.Errorf("no grant is attached to %s", req.Target))
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	return mux
}

// ProfileFile is what the app edits: the profiles as the file has them, or as the connections make them.
type ProfileFile struct {
	Path     string               `json:"path"`
	Exists   bool                 `json:"exists"`
	Profiles []config.ProfileEdit `json:"profiles"`
}

// editProfiles changes the file of the profiles, one change at a time, and tells the app.
func (d *Daemon) editProfiles(w http.ResponseWriter, change func(*config.Config) error) {
	d.editMu.Lock()
	defer d.editMu.Unlock()
	cfg, _, err := config.LoadRaw(d.ConfigPath)
	if err == nil {
		err = change(cfg)
	}
	if err == nil {
		err = cfg.Save(d.ConfigPath)
	}
	if err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	d.Hub.Publish(HubEvent{Type: EventProfiles})
	writeJSON(w, http.StatusOK, ProfileFile{Path: d.ConfigPath, Exists: true, Profiles: cfg.Edits()})
}

// Start asks the person once, then starts the grant, and attaches it when it names one sandbox.
func (d *Daemon) Start(ctx context.Context, req StartRequest) (GrantView, error) {
	d.init()
	cfg, err := config.Load(d.ConfigPath)
	if err != nil {
		return GrantView{}, err
	}
	profile, err := cfg.Profile(req.Profile)
	if err != nil {
		return GrantView{}, err
	}
	if req.All == (req.Target != "") {
		return GrantView{}, errors.New("name one target, or ask for all sandboxes")
	}
	length := min(config.DefaultGrant, profile.MaxGrant.Duration)
	if req.For != "" {
		if length, err = time.ParseDuration(req.For); err != nil || length <= 0 {
			return GrantView{}, fmt.Errorf("bad length %q", req.For)
		}
	}
	if length > profile.MaxGrant.Duration {
		return GrantView{}, fmt.Errorf("the profile %s allows grants of at most %s", profile.Name, profile.MaxGrant.Duration)
	}
	target := req.Target
	if req.All {
		target = AllTargets
	}
	if !req.Approved {
		ok, err := d.Approver.Approve(ctx, GrantApproval(profile, target, length))
		if err != nil {
			return GrantView{}, err
		}
		if !ok {
			d.Audit.Record(Event{Event: "grant", Profile: profile.Name, Target: target, Outcome: "denied"})
			return GrantView{}, errors.New("the grant was not approved")
		}
	}
	now := d.Now()
	g := &grant{
		ID: newID("g_"), Profile: profile.Name, profile: profile, infisical: cfg.Infisical, cfg: cfg,
		Target: target, Created: now, Expires: now.Add(length), attachments: map[string]*attachment{},
	}
	d.mu.Lock()
	d.grants[g.ID] = g
	d.mu.Unlock()
	g.timer = time.AfterFunc(length, func() { d.end(g, "the grant reached its end") })
	d.Audit.Record(Event{Event: "grant", Grant: g.ID, Profile: g.Profile, Target: target, Detail: Short(length), Outcome: "started"})
	d.Hub.Publish(HubEvent{Type: EventGrants})
	if !req.All {
		if err := d.attach(ctx, g, req.Target); err != nil {
			d.end(g, "its first attachment failed")
			return GrantView{}, err
		}
	}
	return g.view(), nil
}

// StartQuestion is the text of the approval prompt.
func StartQuestion(p *config.Profile, target string, length time.Duration) string {
	if target == AllTargets {
		return fmt.Sprintf("Give the profile %q to ALL sandboxes for %s?\n\nEach sandbox that you attach gets these rights "+
			"with no prompt:\n%s", p.Name, Short(length), p.Summary())
	}
	return fmt.Sprintf("Give the profile %q to %s for %s?\n\n%s", p.Name, Redact(target), Short(length), p.Summary())
}

// Short writes a length as a person reads it: "8h", "1h30m" or "45s", not "8h0m0s".
func Short(d time.Duration) string {
	s := d.Round(time.Second).String()
	if strings.HasSuffix(s, "m0s") {
		s = strings.TrimSuffix(s, "0s")
	}
	if strings.HasSuffix(s, "h0m") {
		s = strings.TrimSuffix(s, "0m")
	}
	return s
}

// AttachAll attaches an open grant for all sandboxes to one more sandbox, with no prompt.
func (d *Daemon) AttachAll(ctx context.Context, req AttachRequest) (GrantView, error) {
	d.init()
	if req.Target == "" {
		return GrantView{}, errors.New("name a target")
	}
	var found *grant
	d.mu.Lock()
	for _, g := range d.grants {
		if g.Target == AllTargets && !g.ended && (req.Profile == "" || g.Profile == req.Profile) {
			if found != nil && req.Profile == "" {
				d.mu.Unlock()
				return GrantView{}, errors.New("more than one grant covers all sandboxes: name the profile")
			}
			found = g
		}
	}
	d.mu.Unlock()
	if found == nil {
		return GrantView{}, errors.New("no open grant covers all sandboxes: start one with `munikey grant start --all`")
	}
	if err := d.attach(ctx, found, req.Target); err != nil {
		return GrantView{}, err
	}
	return found.view(), nil
}

// Revoke ends a grant now.
func (d *Daemon) Revoke(id string) error {
	d.mu.Lock()
	g, ok := d.grants[id]
	d.mu.Unlock()
	if !ok {
		return fmt.Errorf("no grant %s", id)
	}
	d.end(g, "the person revoked it")
	return nil
}

// Detach ends the attachments on one sandbox, and the grants that named only that sandbox.
//
// The target matches by its redacted name too, so sbx_<id> from "munikey grant list" detaches the sandbox, and so
// does a newer SSH credential of the same sandbox.
func (d *Daemon) Detach(target string) int {
	type hit struct {
		g      *grant
		target string
	}
	d.mu.Lock()
	var hits []hit
	for _, g := range d.grants {
		if attached, ok := g.attachedAs(target); ok {
			hits = append(hits, hit{g, attached})
		}
	}
	d.mu.Unlock()
	for _, h := range hits {
		if h.g.Target == h.target {
			d.end(h.g, "its sandbox detached")
			continue
		}
		if a := h.g.removeAttachment(h.target); a != nil {
			a.stop(true)
			d.Audit.Record(Event{Event: "detach", Grant: h.g.ID, Profile: h.g.Profile, Target: h.target})
			d.Hub.Publish(HubEvent{Type: EventGrants})
		}
	}
	return len(hits)
}

// StatusView says how the broker runs.
type StatusView struct {
	Version     string `json:"version"`
	Home        string `json:"home"`
	ConfigPath  string `json:"config_path"`
	ConfigError string `json:"config_error,omitempty"`
	// App says that an app answers the approval questions now.
	App bool `json:"app"`
	// Executable is the program of the service, so an app that carries another one can start its own.
	Executable string `json:"executable,omitempty"`
}

func (d *Daemon) Status() StatusView {
	view := StatusView{Version: d.Version, Home: d.Home, ConfigPath: d.ConfigPath, App: d.Hub != nil && d.Hub.Listening()}
	if exe, err := executable(); err == nil {
		view.Executable = exe
	}
	if _, err := config.Load(d.ConfigPath); err != nil && !errors.Is(err, config.ErrNoProfiles) {
		view.ConfigError = err.Error()
	}
	return view
}

// ProfileView is what the app shows of a profile.
type ProfileView struct {
	Name           string               `json:"name"`
	MaxSeconds     int64                `json:"max_seconds"`
	DefaultSeconds int64                `json:"default_seconds"`
	Summary        string               `json:"summary"`
	Services       []config.ServiceView `json:"services"`
}

// Profiles reads the file again, so the app shows each edit.
func (d *Daemon) Profiles() ([]ProfileView, error) {
	cfg, err := config.Load(d.ConfigPath)
	if errors.Is(err, config.ErrNoProfiles) {
		return []ProfileView{}, nil
	}
	if err != nil {
		return nil, err
	}
	views := []ProfileView{}
	for _, name := range cfg.ProfileNames() {
		p := cfg.Profiles[name]
		views = append(views, ProfileView{Name: name, MaxSeconds: int64(p.MaxGrant.Seconds()),
			DefaultSeconds: int64(min(config.DefaultGrant, p.MaxGrant.Duration).Seconds()), Summary: p.Summary(), Services: p.Services()})
	}
	return views, nil
}

// events streams the hub's events to the app, as server-sent events.
func (d *Daemon) events(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if d.Hub == nil || !ok {
		writeError(w, http.StatusNotFound, errors.New("this service streams no events"))
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-store")
	stream, stop := d.Hub.Subscribe()
	defer stop()
	send := func(e HubEvent) bool {
		data, _ := json.Marshal(e)
		if _, err := fmt.Fprintf(w, "data: %s\n\n", data); err != nil {
			return false
		}
		flusher.Flush()
		return true
	}
	if !send(HubEvent{Type: EventGrants}) {
		return
	}
	keepAlive := time.NewTicker(20 * time.Second)
	defer keepAlive.Stop()
	for {
		select {
		case e, open := <-stream:
			if !open || !send(e) {
				return
			}
		case <-keepAlive.C:
			if _, err := fmt.Fprint(w, ": keep-alive\n\n"); err != nil {
				return
			}
			flusher.Flush()
		case <-r.Context().Done():
			return
		}
	}
}

// List shows the open grants.
func (d *Daemon) List() []GrantView {
	d.mu.Lock()
	defer d.mu.Unlock()
	views := make([]GrantView, 0, len(d.grants))
	for _, g := range d.grants {
		views = append(views, g.view())
	}
	sort.Slice(views, func(i, j int) bool { return views[i].Created.Before(views[j].Created) })
	return views
}

func (d *Daemon) end(g *grant, why string) {
	attachments, first := g.finish()
	if !first {
		return
	}
	d.mu.Lock()
	delete(d.grants, g.ID)
	d.mu.Unlock()
	if g.timer != nil {
		g.timer.Stop()
	}
	var wg sync.WaitGroup
	for _, a := range attachments {
		wg.Add(1)
		go func() {
			defer wg.Done()
			a.stop(true)
		}()
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	errs := d.Services.Revoke(ctx, g)
	wg.Wait()
	detail := why
	if len(errs) > 0 {
		detail += "; some leases could not be revoked: " + errors.Join(errs...).Error()
	}
	d.Audit.Record(Event{Event: "grant", Grant: g.ID, Profile: g.Profile, Target: g.Target, Detail: detail, Outcome: "ended"})
	d.Hub.Publish(HubEvent{Type: EventGrants})
}

func (d *Daemon) endAll(why string) {
	d.mu.Lock()
	grants := make([]*grant, 0, len(d.grants))
	for _, g := range d.grants {
		grants = append(grants, g)
	}
	d.mu.Unlock()
	for _, g := range grants {
		d.end(g, why)
	}
}

// grant is one profile, given to one target or to all, until its end.
type grant struct {
	ID        string
	Profile   string
	Target    string
	Created   time.Time
	Expires   time.Time
	profile   *config.Profile
	infisical *config.Infisical
	cfg       *config.Config
	timer     *time.Timer

	mu          sync.Mutex
	ended       bool
	attachments map[string]*attachment
	leases      []issued
}

func (g *grant) live(now time.Time) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return !g.ended && now.Before(g.Expires)
}

func (g *grant) attachment(target string) *attachment {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.attachments[target]
}

// attachedAs finds the target of an attachment that has the same raw target or the same redacted name.
func (g *grant) attachedAs(target string) (string, bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if _, ok := g.attachments[target]; ok {
		return target, true
	}
	name := Redact(target)
	for attached := range g.attachments {
		if Redact(attached) == name {
			return attached, true
		}
	}
	return "", false
}

func (g *grant) removeAttachment(target string) *attachment {
	g.mu.Lock()
	defer g.mu.Unlock()
	a := g.attachments[target]
	delete(g.attachments, target)
	return a
}

// finish marks the grant ended, and returns its attachments the first time only.
func (g *grant) finish() ([]*attachment, bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.ended {
		return nil, false
	}
	g.ended = true
	list := make([]*attachment, 0, len(g.attachments))
	for _, a := range g.attachments {
		list = append(list, a)
	}
	g.attachments = map[string]*attachment{}
	return list, true
}

func (g *grant) addLease(l issued) {
	g.mu.Lock()
	defer g.mu.Unlock()
	l.at = time.Now()
	g.leases = append(g.leases, l)
}

func (g *grant) takeLeases() []issued {
	g.mu.Lock()
	defer g.mu.Unlock()
	leases := g.leases
	g.leases = nil
	return leases
}

func (g *grant) view() GrantView {
	g.mu.Lock()
	defer g.mu.Unlock()
	view := GrantView{ID: g.ID, Profile: g.Profile, Target: Redact(g.Target), Summary: g.profile.Summary(),
		Created: g.Created, Expires: g.Expires, Attachments: []AttachmentView{}}
	for target, a := range g.attachments {
		view.Attachments = append(view.Attachments, AttachmentView{Target: Redact(target), Status: Redact(a.status())})
	}
	sort.Slice(view.Attachments, func(i, j int) bool { return view.Attachments[i].Target < view.Attachments[j].Target })
	return view
}

func newID(prefix string) string {
	data := make([]byte, 5)
	_, _ = rand.Read(data)
	return prefix + strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(data))
}

func readJSON(w http.ResponseWriter, r *http.Request, v any) bool {
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(v); err != nil {
		writeError(w, http.StatusBadRequest, fmt.Errorf("bad request: %w", err))
		return false
	}
	return true
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, err error) {
	writeJSON(w, status, map[string]string{"error": Redact(err.Error())})
}
