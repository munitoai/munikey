package broker

import (
	"bufio"
	"encoding/json"
	"os"
	"sync"
	"time"
)

// Event is one line of the audit trail. It names what happened, and never holds a credential.
type Event struct {
	Time    time.Time `json:"time"`
	Event   string    `json:"event"`
	Grant   string    `json:"grant,omitempty"`
	Profile string    `json:"profile,omitempty"`
	Target  string    `json:"target,omitempty"`
	Service string    `json:"service,omitempty"`
	Detail  string    `json:"detail,omitempty"`
	Outcome string    `json:"outcome,omitempty"`
}

// Audit appends events to a file on the person's machine.
type Audit struct {
	mu   sync.Mutex
	file string
}

func NewAudit(file string) *Audit { return &Audit{file: file} }

func (a *Audit) Record(e Event) {
	if a == nil {
		return
	}
	if e.Time.IsZero() {
		e.Time = time.Now().UTC()
	}
	e.Target, e.Detail = Redact(e.Target), Redact(e.Detail)
	line, err := json.Marshal(e)
	if err != nil {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	f, err := os.OpenFile(a.file, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	defer f.Close()
	_, _ = f.Write(append(line, '\n'))
}

// Tail returns the last n events, the newest last.
func (a *Audit) Tail(n int) []Event {
	events := []Event{}
	if a == nil {
		return events
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	f, err := os.Open(a.file)
	if err != nil {
		return events
	}
	defer f.Close()
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 64<<10), 1<<20)
	for scanner.Scan() {
		var e Event
		if json.Unmarshal(scanner.Bytes(), &e) == nil {
			events = append(events, e)
			if len(events) > 2*n {
				events = append([]Event{}, events[len(events)-n:]...)
			}
		}
	}
	if len(events) > n {
		events = events[len(events)-n:]
	}
	return events
}
