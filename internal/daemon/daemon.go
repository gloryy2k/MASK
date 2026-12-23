package daemon

import (
	"context"
	"os"
	"sync"
	"time"

	"github.com/glory/mask/internal/core"
)

// DefaultApprovalTimeout is how long a gated action waits for a human
// decision before Gate.Execute gets DecisionTimeout (deny) back - an async
// caller with no shared terminal needs much longer than a CLI y/N prompt,
// which can wait indefinitely on a foreground tty.
const DefaultApprovalTimeout = 15 * time.Minute

// Daemon is the one long-lived Core per project that `mask serve` keeps
// alive: a single Bus/Gate/Queue instance many calls share, instead of each
// CLI command building its own and exiting. It holds the only asyncApprover
// for the project, so approvals submitted from different callers (an MCP
// tool call, a human in the TUI) are resolved through the same place.
type Daemon struct {
	Project *core.ProjectConfig
	Bus     *core.Bus
	Gate    *core.Gate
	Queue   *core.Queue

	approver *asyncApprover
	submitMu sync.Mutex // serializes the short correlate-the-approval_id phase of Submit, not a.Run()

	auditFile *os.File
}

// New builds a Daemon for proj, opening (and keeping open for the process's
// life) the project's audit.log.
func New(proj *core.ProjectConfig, projectDir string) (*Daemon, error) {
	auditFile, err := core.OpenAudit(projectDir)
	if err != nil {
		return nil, err
	}
	bus := core.NewBus(core.AuditWriter(auditFile, nil))
	approver := newAsyncApprover(DefaultApprovalTimeout)
	gate := core.NewGate(bus, approver, &proj.Scope)
	state := &core.State{Project: proj.Name, Device: proj.Device}
	queue := core.NewQueue(state)
	return &Daemon{Project: proj, Bus: bus, Gate: gate, Queue: queue, approver: approver, auditFile: auditFile}, nil
}

// Close releases what New opened.
func (d *Daemon) Close() error {
	return d.auditFile.Close()
}

// SubmitResult is what Submit returns immediately - it never blocks for a
// human decision (CONTRACTS §6: MCP v1.x gets `{status:"pending_approval",
// approval_id}` instead of a hung tool call).
type SubmitResult struct {
	Pending    bool   // true: gated and awaiting a decision: ApprovalID is set, Err is not
	ApprovalID string // set only when Pending
	Err        error  // set only when !Pending: the already-known outcome (nil, or core.ErrDenied, or action.Run's own error)
}

// Submit runs action through the Gate in its own goroutine and returns as
// soon as the outcome is known *or* an approval_id has been assigned -
// whichever happens first. A non-gated action (or one already resolved
// before this function notices) returns with Pending=false right away; a
// gated action returns Pending=true almost immediately, long before a human
// resolves it - the goroutine keeps running and completes action.Run() in
// the background once Resolve is called.
func (d *Daemon) Submit(ctx context.Context, action core.GatedAction) SubmitResult {
	d.submitMu.Lock()
	sub := d.Bus.Subscribe()
	defer d.Bus.Unsubscribe(sub)

	done := make(chan error, 1)
	go func() { done <- d.Gate.Execute(ctx, action) }()

	for {
		select {
		case err := <-done:
			d.submitMu.Unlock()
			return SubmitResult{Err: err}
		case ev := <-sub:
			if ev.Type == "approval.requested" {
				id, _ := ev.Fields["approval_id"].(string)
				d.submitMu.Unlock()
				return SubmitResult{Pending: true, ApprovalID: id}
			}
		}
	}
}

// Resolve delivers a human decision for a pending approval_id (from the
// TUI's Approvals view, or a `mask approve`/`mask deny` CLI talking to this
// daemon). Returns false if the id is unknown or already resolved/expired.
func (d *Daemon) Resolve(approvalID string, decision core.Decision) bool {
	return d.approver.resolve(approvalID, decision)
}
