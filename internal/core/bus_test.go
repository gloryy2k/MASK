package core

import (
	"bufio"
	"bytes"
	"encoding/json"
	"io"
	"testing"
	"time"
)

func TestBusPublishAssignsMonotonicSeqAndWritesAudit(t *testing.T) {
	var audit bytes.Buffer
	bus := NewBus(&audit)

	bus.Publish(Event{Type: "action.started", Fields: map[string]any{"action": "ssl-unpin"}})
	bus.Publish(Event{Type: "step", Fields: map[string]any{"i": 1}})

	scanner := bufio.NewScanner(&audit)
	var seqs []float64
	for scanner.Scan() {
		var m map[string]any
		if err := json.Unmarshal(scanner.Bytes(), &m); err != nil {
			t.Fatalf("audit line not valid NDJSON: %v", err)
		}
		seqs = append(seqs, m["seq"].(float64))
	}
	if len(seqs) != 2 {
		t.Fatalf("want 2 audit lines, got %d", len(seqs))
	}
	if seqs[0] != 1 || seqs[1] != 2 {
		t.Fatalf("want monotonic seq [1,2], got %v", seqs)
	}
}

func TestBusSubscribeReceivesEvents(t *testing.T) {
	bus := NewBus(io.Discard)
	ch := bus.Subscribe()
	bus.Publish(Event{Type: "progress"})
	select {
	case ev := <-ch:
		if ev.Type != "progress" {
			t.Fatalf("unexpected event: %+v", ev)
		}
	default:
		t.Fatal("subscriber did not receive published event")
	}
}

func TestBusUnsubscribeStopsDelivery(t *testing.T) {
	bus := NewBus(io.Discard)
	ch := bus.Subscribe()
	bus.Unsubscribe(ch)
	bus.Publish(Event{Type: "progress"})
	select {
	case ev, ok := <-ch:
		if ok {
			t.Fatalf("unsubscribed channel should not receive events, got %+v", ev)
		}
	default:
	}
	if len(bus.subs) != 0 {
		t.Fatalf("want subs slice empty after unsubscribe, got %d", len(bus.subs))
	}
}

// TestBusSubscribeDropsWhenSubscriberBufferFull is the Phase 5 gap named in
// Subscribe's own doc comment ("best-effort/non-blocking") rather than left
// as an assumption: a slow/absent subscriber whose buffer (64) fills up must
// never block Publish, must not affect a different, actively-drained
// subscriber, and must not cause the audit NDJSON (the single-writer record
// of record) to lose any event.
func TestBusSubscribeDropsWhenSubscriberBufferFull(t *testing.T) {
	var audit bytes.Buffer
	bus := NewBus(&audit)
	slow := bus.Subscribe() // never drained - exceeds its buffer well before n events
	fast := bus.Subscribe()

	const n = 200
	fastGot := 0
	fastDone := make(chan struct{})
	go func() {
		for i := 0; i < n; i++ {
			<-fast
			fastGot++
		}
		close(fastDone)
	}()

	publishDone := make(chan struct{})
	go func() {
		for i := 0; i < n; i++ {
			bus.Publish(Event{Type: "step", Fields: map[string]any{"i": i}})
		}
		close(publishDone)
	}()

	select {
	case <-publishDone:
	case <-time.After(2 * time.Second):
		t.Fatal("Publish blocked - a full, undrained subscriber buffer must never block the single writer")
	}

	select {
	case <-fastDone:
	case <-time.After(2 * time.Second):
		t.Fatal("an actively-drained subscriber must still receive every event, unaffected by the slow one")
	}
	if fastGot != n {
		t.Fatalf("want fast subscriber to receive all %d events, got %d", n, fastGot)
	}

	if got := len(slow); got != cap(slow) {
		t.Fatalf("want the slow, undrained subscriber capped at its own buffer size %d, got %d", cap(slow), got)
	}

	scanner := bufio.NewScanner(&audit)
	lines := 0
	for scanner.Scan() {
		lines++
	}
	if lines != n {
		t.Fatalf("audit NDJSON must record every event regardless of subscriber drops, want %d got %d", n, lines)
	}
}
