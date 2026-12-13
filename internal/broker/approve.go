package broker

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/munitoai/munikey/internal/config"
)

// ApprovalTimeout is how long the person has to answer. No answer is a refusal.
const ApprovalTimeout = 60 * time.Second

// Approval is one question to the person: a grant to start, or a tool call that the profile asks about.
type Approval struct {
	ID       string               `json:"id"`
	Kind     string               `json:"kind"`
	Profile  string               `json:"profile"`
	Target   string               `json:"target"`
	All      bool                 `json:"all,omitempty"`
	Seconds  int64                `json:"seconds,omitempty"`
	Services []config.ServiceView `json:"services,omitempty"`
	Tool     string               `json:"tool,omitempty"`
	Service  string               `json:"service,omitempty"`
	// Message is the whole question as text, for a dialog that shows only text.
	Message string    `json:"message"`
	Expires time.Time `json:"expires"`
}

const (
	KindGrant = "grant"
	KindTool  = "tool"
)

// Approver asks the person a question, and returns true only for a clear yes.
type Approver interface {
	Approve(ctx context.Context, question Approval) (bool, error)
}

// GrantApproval is the question for a grant.
func GrantApproval(p *config.Profile, target string, length time.Duration) Approval {
	return Approval{
		Kind: KindGrant, Profile: p.Name, Target: Redact(target), All: target == AllTargets,
		Seconds: int64(length.Seconds()), Services: p.Services(), Message: StartQuestion(p, target, length),
	}
}

// Hub sends each question to the app, when an app listens, and waits for its answer. With no app, it asks the
// fallback, such as a dialog. It also sends the app each change of the grants.
type Hub struct {
	Fallback Approver

	mu          sync.Mutex
	subscribers map[chan HubEvent]struct{}
	pending     map[string]*pending
}

type pending struct {
	question Approval
	answer   chan bool
}

// HubEvent is one event of the stream to the app.
type HubEvent struct {
	Type     string    `json:"type"`
	Approval *Approval `json:"approval,omitempty"`
	ID       string    `json:"id,omitempty"`
}

const (
	EventApproval       = "approval"
	EventApprovalClosed = "approval_closed"
	EventGrants         = "grants"
	EventConnections    = "connections"
	EventProfiles       = "profiles"
)

func (h *Hub) init() {
	if h.subscribers == nil {
		h.subscribers = map[chan HubEvent]struct{}{}
		h.pending = map[string]*pending{}
	}
}

// Listening says whether an app answers the questions now.
func (h *Hub) Listening() bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.subscribers) > 0
}

func (h *Hub) Approve(ctx context.Context, question Approval) (bool, error) {
	h.mu.Lock()
	h.init()
	if len(h.subscribers) == 0 {
		h.mu.Unlock()
		if h.Fallback == nil {
			return false, errNoDialog
		}
		return h.Fallback.Approve(ctx, question)
	}
	question.ID = newID("q_")
	question.Expires = time.Now().Add(ApprovalTimeout)
	p := &pending{question: question, answer: make(chan bool, 1)}
	h.pending[question.ID] = p
	h.broadcastLocked(HubEvent{Type: EventApproval, Approval: &p.question})
	h.mu.Unlock()

	timer := time.NewTimer(ApprovalTimeout)
	defer timer.Stop()
	var approved bool
	select {
	case approved = <-p.answer:
	case <-timer.C:
	case <-ctx.Done():
	}
	h.mu.Lock()
	delete(h.pending, question.ID)
	h.broadcastLocked(HubEvent{Type: EventApprovalClosed, ID: question.ID})
	h.mu.Unlock()
	return approved, nil
}

// Answer records the person's answer to one question.
func (h *Hub) Answer(id string, approved bool) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.init()
	p, ok := h.pending[id]
	if !ok {
		return fmt.Errorf("no open question %s: it may have timed out", id)
	}
	select {
	case p.answer <- approved:
	default:
	}
	return nil
}

// Subscribe starts a stream of events. It begins with each open question. Call the returned function to stop.
func (h *Hub) Subscribe() (<-chan HubEvent, func()) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.init()
	ch := make(chan HubEvent, 32)
	for _, p := range h.pending {
		ch <- HubEvent{Type: EventApproval, Approval: &p.question}
	}
	h.subscribers[ch] = struct{}{}
	return ch, func() {
		h.mu.Lock()
		defer h.mu.Unlock()
		if _, ok := h.subscribers[ch]; ok {
			delete(h.subscribers, ch)
			close(ch)
		}
	}
}

// Publish sends an event to each app.
func (h *Hub) Publish(e HubEvent) {
	if h == nil {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	h.init()
	h.broadcastLocked(e)
}

func (h *Hub) broadcastLocked(e HubEvent) {
	for ch := range h.subscribers {
		select {
		case ch <- e:
		default:
			// A slow app misses an event, and reads the state again at its next event.
		}
	}
}

// Dialog asks with a window of the desktop: a dialog on macOS, zenity on Linux.
type Dialog struct {
	Timeout time.Duration
}

var errNoDialog = errors.New("this machine cannot show an approval window: start the grant from a terminal, or open the app")

func (d Dialog) Approve(ctx context.Context, question Approval) (bool, error) {
	timeout := d.Timeout
	if timeout == 0 {
		timeout = ApprovalTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout+10*time.Second)
	defer cancel()
	switch runtime.GOOS {
	case "darwin":
		script := fmt.Sprintf(`display dialog %s with title "Munikey" buttons {"Deny", "Approve"} `+
			`default button "Deny" cancel button "Deny" with icon caution giving up after %d`,
			appleString(question.Message), int(timeout.Seconds()))
		out, err := exec.CommandContext(ctx, "/usr/bin/osascript", "-e", script).Output()
		if err != nil {
			// The Deny button is the cancel button, so osascript fails when the person denies.
			return false, nil
		}
		answer := string(out)
		return strings.Contains(answer, "button returned:Approve") && !strings.Contains(answer, "gave up:true"), nil
	case "linux":
		zenity, err := exec.LookPath("zenity")
		if err != nil {
			return false, errNoDialog
		}
		cmd := exec.CommandContext(ctx, zenity, "--question", "--title=Munikey", "--text="+question.Message,
			"--ok-label=Approve", "--cancel-label=Deny", fmt.Sprintf("--timeout=%d", int(timeout.Seconds())))
		return cmd.Run() == nil, nil
	}
	return false, errNoDialog
}

func appleString(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `"`, `\"`)
	return `"` + s + `"`
}
