// Package core implements the MASK Core layer: response envelope, event bus,
// scope, approval gate, state and audit — per docs/CONTRACTS.md.
package core

// SchemaVersion is the stable schema_version for the --json response envelope
// (CONTRACTS §1). Bump on breaking changes only.
const SchemaVersion = "0.1"

// Exit codes per CONTRACTS §1.
const (
	ExitOK        = 0 // ok
	ExitGeneral   = 1 // lỗi chung / runtime
	ExitUsage     = 2 // sai cú pháp hoặc thiếu dependency (doctor fail)
	ExitDenied    = 3 // bị từ chối bởi gate / scope
	ExitDevice    = 4 // lỗi thiết bị / kết nối
	ExitPartial   = 5 // hoàn thành một phần / verify-failed
	ExitUnsupport = 6 // ngoài khả năng
)

// Warning is an envelope warning entry (CONTRACTS §1).
type Warning struct {
	Code string `json:"code"`
	Msg  string `json:"msg"`
}

// Error is the envelope error entry (CONTRACTS §1). Hint must be derived from
// MASK's own code, never echoed verbatim from target stdout/stderr (§10 invariant 2).
type Error struct {
	Code  string `json:"code"`
	Msg   string `json:"msg"`
	Where string `json:"where"`
	Hint  string `json:"hint,omitempty"`
}

// Envelope is the single --json response shape every command returns (CONTRACTS §1).
type Envelope struct {
	SchemaVersion string    `json:"schema_version"`
	Command       string    `json:"command"`
	RunID         *string   `json:"run_id"`
	OK            bool      `json:"ok"`
	Data          any       `json:"data"`
	Warnings      []Warning `json:"warnings"`
	Error         *Error    `json:"error"`
}

// NewEnvelope builds an ok envelope for command, with run_id nil for read-only
// commands (devices, doctor) or set for commands that spawn a run (run, mode, setup, scan).
func NewEnvelope(command string, runID *string, data any) *Envelope {
	return &Envelope{
		SchemaVersion: SchemaVersion,
		Command:       command,
		RunID:         runID,
		OK:            true,
		Data:          data,
		Warnings:      []Warning{},
	}
}

// AddWarning appends a warning and keeps OK unchanged (warnings never fail a command by themselves).
func (e *Envelope) AddWarning(code, msg string) {
	e.Warnings = append(e.Warnings, Warning{Code: code, Msg: msg})
}

// Fail marks the envelope as failed with the given error; data may still carry partial results.
func (e *Envelope) Fail(err *Error) {
	e.OK = false
	e.Error = err
}
