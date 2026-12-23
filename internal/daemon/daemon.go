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

	ledger    *approvalLedger
	auditFile *os.File
	ctx       context.Context // long-lived, cancelled only by Close - see Context's doc comment
	cancel    context.CancelFunc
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
	ctx, cancel := context.WithCancel(context.Background())
	d := &Daemon{Project: proj, Bus: bus, Gate: gate, Queue: queue, approver: approver, ledger: newApprovalLedger(), auditFile: auditFile, ctx: ctx, cancel: cancel}
	ledgerSub := bus.Subscribe() // synchronous: must be registered before New returns, see watch's doc comment
	go d.ledger.watch(ctx, bus, ledgerSub)
	return d, nil
}

// Close releases what New opened, cancels Context, and stops the ledger's
// bus subscription.
func (d *Daemon) Close() error {
	d.cancel()
	return d.auditFile.Close()
}

// Context is long-lived (cancelled only by Close), for a gated action's
// execution to keep running under once a tool call that submitted it has
// already returned pending_approval - it must survive long after that
// caller's own request context is gone, since that's the entire point of
// pending_approval. Callers building a GatedAction.Run (or anything passed
// to SubmitFunc) for this daemon should use this, not their own request's
// ctx, for exactly that reason.
func (d *Daemon) Context() context.Context {
	return d.ctx
}

// CheckApproval answers `mask_check_approval` (CONTRACTS §6 MCP v1.x poll
// pattern): "pending" while awaiting a human decision, "allow"/"deny" once
// resolved, or found=false for an approval_id this daemon never saw.
func (d *Daemon) CheckApproval(approvalID string) (status string, found bool) {
	return d.ledger.status(approvalID)
}

// SubmitResult is what Submit returns immediately - it never blocks for a
// human decision (CONTRACTS §6: MCP v1.x gets `{status:"pending_approval",
// approval_id}` instead of a hung tool call).
type SubmitResult struct {
	Pending    bool   // true: gated and awaiting a decision: ApprovalID is set, Err is not
	ApprovalID string // set only when Pending
	Err        error  // set only when !Pending: the already-known outcome (nil, or core.ErrDenied, or action.Run's own error)
}

// Submit runs action through the Gate and returns as soon as the outcome is
// known *or* an approval_id has been assigned - whichever happens first. A
// non-gated action (or one already resolved before this function notices)
// returns with Pending=false right away; a gated action returns Pending=true
// almost immediately, long before a human resolves it - the Gate keeps
// running in the background and completes action.Run() once Resolve is
// called.
func (d *Daemon) Submit(ctx context.Context, action core.GatedAction) SubmitResult {
	_, _, pendingID, err := d.runAsync(ctx, func() (*core.Envelope, int, error) {
		return nil, 0, d.Gate.Execute(d.ctx, action)
	})
	if pendingID != "" {
		return SubmitResult{Pending: true, ApprovalID: pendingID}
	}
	return SubmitResult{Err: err}
}

// SubmitFunc runs fn - which may call Gate.Execute any number of times, e.g.
// a composite multi-step CLI command - and returns as soon as fn completes
// *or* the FIRST approval.requested event fires, whichever happens first.
//
// shortcut: only fn's FIRST gated step is visible to the caller as a
// pending_approval id. If fn has further gated steps after that one
// resolves, there is currently no way for a remote (MCP) caller to learn
// about them until it calls the tool again - which re-runs fn from the
// start, redoing already-completed steps. Fine for a single-gated-step
// command; upgrade (make fn resumable/step-addressable) before exposing a
// command whose normal use has more than one gated step back-to-back.
func (d *Daemon) SubmitFunc(ctx context.Context, fn func() (*core.Envelope, int, error)) (env *core.Envelope, code int, pendingApprovalID string) {
	env, code, pendingApprovalID, _ = d.runAsync(ctx, fn)
	return env, code, pendingApprovalID
}

func (d *Daemon) runAsync(ctx context.Context, fn func() (*core.Envelope, int, error)) (env *core.Envelope, code int, pendingApprovalID string, err error) {
	d.submitMu.Lock()
	sub := d.Bus.Subscribe()
	defer d.Bus.Unsubscribe(sub)

	type result struct {
		env  *core.Envelope
		code int
		err  error
	}
	done := make(chan result, 1)
	go func() { e, c, er := fn(); done <- result{e, c, er} }()

	for {
		select {
		case r := <-done:
			d.submitMu.Unlock()
			return r.env, r.code, "", r.err
		case ev := <-sub:
			if ev.Type == "approval.requested" {
				id, _ := ev.Fields["approval_id"].(string)
				d.submitMu.Unlock()
				return nil, 0, id, nil
			}
		case <-ctx.Done():
			// Only gives up on waiting to learn the outcome/pending id - fn
			// itself keeps running under d.ctx (Context's doc comment),
			// unaffected by the caller's own context ending.
			d.submitMu.Unlock()
			return nil, 0, "", ctx.Err()
		}
	}
}

// Resolve delivers a human decision for a pending approval_id (from the
// TUI's Approvals view, or a `mask approve`/`mask deny` CLI talking to this
// daemon). Returns false if the id is unknown or already resolved/expired.
func (d *Daemon) Resolve(approvalID string, decision core.Decision) bool {
	return d.approver.resolve(approvalID, decision)
}
