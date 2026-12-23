package daemon

import (
	"context"
	"sync"

	"github.com/glory/mask/internal/core"
)

// approvalLedger remembers every approval_id this daemon has seen and its
// latest known status, for `mask_check_approval` - a poll, not the same
// channel core.Gate blocks the action's own goroutine on (asyncApprover).
// It subscribes to the Bus once for the daemon's whole life, independent of
// any particular Submit call.
type approvalLedger struct {
	mu       sync.Mutex
	statuses map[string]string // approval_id -> "pending" | "allow" | "deny" | "timeout"
}

func newApprovalLedger() *approvalLedger {
	return &approvalLedger{statuses: make(map[string]string)}
}

// watch consumes sub - a channel the caller must have already obtained via
// bus.Subscribe() *before* starting this goroutine (not inside it), so no
// approval.requested published right after Daemon.New returns can race past
// an as-yet-unregistered subscriber and be missed forever.
func (l *approvalLedger) watch(ctx context.Context, bus *core.Bus, sub <-chan core.Event) {
	defer bus.Unsubscribe(sub)
	for {
		select {
		case <-ctx.Done():
			return
		case ev := <-sub:
			switch ev.Type {
			case "approval.requested":
				if id, ok := ev.Fields["approval_id"].(string); ok {
					l.set(id, "pending")
				}
			case "approval.resolved":
				id, _ := ev.Fields["approval_id"].(string)
				decision, _ := ev.Fields["decision"].(core.Decision)
				if id != "" {
					l.set(id, string(decision))
				}
			}
		}
	}
}

func (l *approvalLedger) set(id, status string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.statuses[id] = status
}

func (l *approvalLedger) status(id string) (string, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	s, ok := l.statuses[id]
	return s, ok
}
