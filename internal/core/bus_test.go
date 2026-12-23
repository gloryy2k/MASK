package core

import (
	"bufio"
	"bytes"
	"encoding/json"
	"io"
	"testing"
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
