package core

import (
	"encoding/json"
	"io"
	"sync"
	"time"
)

// Bus is the single-writer event bus (CONTRACTS §2): every event goes through
// Publish, which assigns a monotonic seq, writes the NDJSON audit line, and
// fans out to subscribers (TUI, future MCP progress). Audit NDJSON is always on.
type Bus struct {
	mu    sync.Mutex
	seq   int
	audit io.Writer
	subs  []chan Event
}

// NewBus creates a Bus that writes every published event as one NDJSON line
// to audit (audit is always-on per CLAUDE.md / CONTRACTS §10).
func NewBus(audit io.Writer) *Bus {
	return &Bus{audit: audit}
}

// Subscribe returns a channel receiving every event published from now on.
// Delivery is best-effort (non-blocking): a slow/absent subscriber never blocks Publish.
func (b *Bus) Subscribe() <-chan Event {
	b.mu.Lock()
	defer b.mu.Unlock()
	ch := make(chan Event, 64)
	b.subs = append(b.subs, ch)
	return ch
}

// Unsubscribe removes a channel returned by Subscribe. Needed by short-lived
// subscribers (e.g. a daemon correlating one submitted action's own
// approval.requested event) so they don't accumulate on the Bus forever -
// TUI/audit subscribe once for the process's life and never need this.
func (b *Bus) Unsubscribe(ch <-chan Event) {
	b.mu.Lock()
	defer b.mu.Unlock()
	for i, s := range b.subs {
		if s == ch {
			b.subs = append(b.subs[:i], b.subs[i+1:]...)
			return
		}
	}
}

// Publish assigns seq/ts if unset, writes the audit NDJSON line, and fans out
// to subscribers. This is the only path that mutates bus state (single-writer).
func (b *Bus) Publish(ev Event) Event {
	b.mu.Lock()
	b.seq++
	ev.Seq = b.seq
	if ev.TS.IsZero() {
		ev.TS = time.Now()
	}
	line, err := json.Marshal(ev)
	if err == nil && b.audit != nil {
		b.audit.Write(append(line, '\n'))
	}
	subs := make([]chan Event, len(b.subs))
	copy(subs, b.subs)
	b.mu.Unlock()

	for _, s := range subs {
		select {
		case s <- ev:
		default:
		}
	}
	return ev
}
