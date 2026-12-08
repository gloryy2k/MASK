package core

import (
	"strconv"
	"sync"
)

// State is Core's in-memory run state. Nothing outside this package writes to
// it directly — all mutation goes through Queue.Submit, keeping Core
// single-writer even with CLI+TUI+MCP front-ends later (Final Plan §6.3).
type State struct {
	mu      sync.Mutex
	runSeq  int
	Project string
	Device  string
}

// NextRunID returns the next run id ("r1", "r2", ...) for commands that spawn
// a run (CONTRACTS §1).
func (s *State) NextRunID() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.runSeq++
	return "r" + strconv.Itoa(s.runSeq)
}

// Command is one state-mutating request from an actor, queued so Core stays
// single-writer regardless of how many front-ends submit commands.
type Command struct {
	Actor Actor
	Run   func(*State) error
}

// Queue serializes Command execution against one State.
type Queue struct {
	mu    sync.Mutex
	state *State
}

// NewQueue builds a Queue bound to state.
func NewQueue(state *State) *Queue { return &Queue{state: state} }

// Submit runs cmd.Run against the queue's State while holding its lock, so
// concurrent submits from different actors never interleave.
func (q *Queue) Submit(cmd Command) error {
	q.mu.Lock()
	defer q.mu.Unlock()
	return cmd.Run(q.state)
}
