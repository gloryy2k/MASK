package core

import (
	"encoding/json"
	"time"
)

// Actor identifies who/what caused an event or action (CONTRACTS §2, §6).
type Actor string

const (
	ActorHuman  Actor = "human"
	ActorAgent  Actor = "agent"
	ActorSystem Actor = "system"
)

// Trust marks data origin so untrusted target content never flows into the
// command/hint channel (CONTRACTS §2 fencing, §10 invariant 2).
const (
	TrustUntrusted = "untrusted"
)

// EventVersion is the stable NDJSON event schema version ("v" field).
const EventVersion = 1

// Event is one NDJSON line on the bus. Common fields are fixed; Fields carries
// the type-specific payload flattened at the top level (not nested under "data"),
// per CONTRACTS §2.
type Event struct {
	TS      time.Time
	RunID   string
	Seq     int // assigned by Bus.Publish; monotonic within a run
	Actor   Actor
	Type    string
	Project string
	Fields  map[string]any
}

// MarshalJSON flattens Fields with the common fields at the top level. Common
// field names always win on collision.
func (e Event) MarshalJSON() ([]byte, error) {
	m := make(map[string]any, len(e.Fields)+6)
	for k, v := range e.Fields {
		m[k] = v
	}
	m["v"] = EventVersion
	m["ts"] = e.TS.UTC().Format("2006-01-02T15:04:05.000Z")
	m["run_id"] = e.RunID
	m["seq"] = e.Seq
	m["actor"] = e.Actor
	m["type"] = e.Type
	m["project"] = e.Project
	return json.Marshal(m)
}
