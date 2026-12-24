package core

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"sync"
)

// ErrDenied is returned by Gate.Execute when a gated action is not approved,
// including default-deny for an unknown capability (CONTRACTS §6, §10 invariant 4).
var ErrDenied = errors.New("gate: denied")

// Decision is the approver's verdict (CONTRACTS §6).
type Decision string

const (
	DecisionAllow   Decision = "allow"
	DecisionDeny    Decision = "deny"
	DecisionTimeout Decision = "timeout"
)

// capInfo classifies one capability (CONTRACTS §5 — closed list).
type capInfo struct {
	Gated bool
	Scope string // "app" | "device" | "-"
}

// capabilities is the CLOSED capability-class table (CONTRACTS §5). A
// capability absent from this map is unknown and MUST default-deny
// (§10 invariant 4) — adding a capability means adding it here, classified.
var capabilities = map[string]capInfo{
	"device.read":         {Gated: false, Scope: "app"},
	"frida.inject":        {Gated: false, Scope: "app"},
	"frida.inject_custom": {Gated: true, Scope: "app"},
	"device.module_cfg":   {Gated: true, Scope: "device"},
	"device.wide.cert":    {Gated: true, Scope: "device"},
	"device.wide.proxy":   {Gated: true, Scope: "device"},
	"apk.modify":          {Gated: true, Scope: "app"},
	"fs.delete":           {Gated: true, Scope: "device"},
	"net.egress":          {Gated: true, Scope: "-"},
}

// destructive capability classes never allow batch "approve all" (CONTRACTS §6.5).
var destructive = map[string]bool{
	"device.wide.cert":  true,
	"device.wide.proxy": true,
	"apk.modify":        true,
	"fs.delete":         true,
	"net.egress":        true,
}

// ApprovalRequest is the JSON shape sent to the approver (CONTRACTS §6).
type ApprovalRequest struct {
	ApprovalID   string   `json:"approval_id"`
	Title        string   `json:"title"`
	Capabilities []string `json:"capabilities"`
	DeviceWide   bool     `json:"device_wide"`
	Target       string   `json:"target"`
	Actor        Actor    `json:"actor"`
	Argv         []string `json:"argv"`
	Batchable    bool     `json:"batchable"`
}

// Approver resolves an approval request (TUI prompt, CLI confirm, or MCP
// pending_approval wait in v1.x). Returning a non-allow Decision, or an error,
// denies.
type Approver interface {
	Approve(ctx context.Context, req ApprovalRequest) (Decision, error)
}

// GatedAction is one action routed through the gate (CONTRACTS §6). Argv must
// be exactly what Run will exec (single-path, §10 invariant 1).
type GatedAction struct {
	Actor        Actor
	Capabilities []string
	Target       string
	Argv         []string
	Title        string
	Run          func() error
}

// Gate is the Core-level approval gate: default-deny, blocks synchronously,
// classifies by capability (CONTRACTS §6). Scope is optional (nil = no
// self-attest warning available, e.g. commands that don't touch a project).
type Gate struct {
	Bus      *Bus
	Approver Approver
	Scope    *Scope

	idMu   sync.Mutex
	nextID int
}

// NewGate builds a Gate. A nil Approver makes every gated action default-deny.
func NewGate(bus *Bus, approver Approver, scope *Scope) *Gate {
	return &Gate{Bus: bus, Approver: approver, Scope: scope}
}

// Execute classifies a.Capabilities, denies unknown ones outright, and for any
// gated capability blocks on approval before running a.Run(). Non-gated
// actions run immediately. (CONTRACTS §6 decision flow, steps 1-6.)
func (g *Gate) Execute(ctx context.Context, a GatedAction) error {
	if g.scopeDenied(a) {
		return ErrDenied
	}

	gated := false
	for _, c := range a.Capabilities {
		info, known := capabilities[c]
		if !known {
			g.publishDenied(a, "gate.unknown_capability", "capability khong trong danh sach da biet: "+c)
			return ErrDenied
		}
		if info.Gated {
			gated = true
		}
	}

	if !gated {
		return a.Run()
	}

	req := ApprovalRequest{
		ApprovalID:   "ap" + strconv.Itoa(g.nextApprovalID()),
		Title:        a.Title,
		Capabilities: a.Capabilities,
		DeviceWide:   strings.HasPrefix(a.Target, "device:"),
		Target:       a.Target,
		Actor:        a.Actor,
		Argv:         a.Argv,
		Batchable:    !anyDestructive(a.Capabilities),
	}
	g.publish("approval.requested", map[string]any{
		"approval_id":  req.ApprovalID,
		"title":        req.Title,
		"capabilities": req.Capabilities,
		"device_wide":  req.DeviceWide,
		"target":       req.Target,
		"actor":        req.Actor,
		"argv":         req.Argv,
		"batchable":    req.Batchable,
	})

	decision, by := g.decide(ctx, req, a.Actor)
	g.publish("approval.resolved", map[string]any{
		"approval_id": req.ApprovalID,
		"decision":    decision,
		"by":          by,
	})

	if decision != DecisionAllow {
		return ErrDenied
	}
	return a.Run()
}

// nextApprovalID allocates a unique id even when two gated actions reach
// Execute concurrently (e.g. mask serve running a human CLI command and an
// MCP agent command on the same project at once) - without the lock, two
// callers can read the same g.nextID and collide on one approval_id.
func (g *Gate) nextApprovalID() int {
	g.idMu.Lock()
	defer g.idMu.Unlock()
	g.nextID++
	return g.nextID
}

// decide asks the Approver, default-denying (timeout) when there is none or
// it errors — never silently allow (CONTRACTS §6 step 4: "Mặc định deny; timeout → deny").
func (g *Gate) decide(ctx context.Context, req ApprovalRequest, actor Actor) (Decision, string) {
	if g.Approver == nil {
		return DecisionTimeout, string(actor)
	}
	d, err := g.Approver.Approve(ctx, req)
	if err != nil || d == "" {
		return DecisionTimeout, string(actor)
	}
	return d, string(actor)
}

// scopeDenied checks a.Target against Scope before any capability
// classification (CONTRACTS §3). In self-attest mode (v0.1 default) it never
// blocks here — it only warns via scope.violation{enforced:false} and lets
// the approval gate below be the real control. In enforced mode (CLAUDE.md
// v1.x gate condition) it denies outright — scope.violation{enforced:true} —
// before an action is even classified, so an out-of-scope action never
// reaches the capability/approval flow at all.
func (g *Gate) scopeDenied(a GatedAction) bool {
	if g.Scope == nil {
		return false
	}
	var allowed, needsConfirm bool
	var requested string
	var allow []string
	if strings.HasPrefix(a.Target, "device:") {
		serial := strings.TrimPrefix(a.Target, "device:")
		allowed, needsConfirm, _ = g.Scope.CheckDevice(serial)
		requested, allow = serial, g.Scope.AllowDevices
	} else if a.Target != "" {
		allowed, needsConfirm, _ = g.Scope.CheckPackage(a.Target)
		requested, allow = a.Target, g.Scope.AllowPackages
	} else {
		return false
	}
	if !allowed {
		g.publish("scope.violation", map[string]any{
			"requested": requested,
			"allow":     allow,
			"enforced":  true,
		})
		return true
	}
	if needsConfirm {
		g.publish("scope.violation", map[string]any{
			"requested": requested,
			"allow":     allow,
			"enforced":  false,
		})
	}
	return false
}

func (g *Gate) publishDenied(a GatedAction, code, msg string) {
	g.publish("error", map[string]any{
		"where": "gate",
		"code":  code,
		"msg":   msg,
		"hint":  "capability phai duoc khai va phan loai trong bang dong (CONTRACTS Muc 5) truoc khi dung",
	})
}

func (g *Gate) publish(eventType string, fields map[string]any) {
	if g.Bus == nil {
		return
	}
	g.Bus.Publish(Event{Type: eventType, Fields: fields})
}

func anyDestructive(caps []string) bool {
	for _, c := range caps {
		if destructive[c] {
			return true
		}
	}
	return false
}
