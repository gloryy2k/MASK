package mastg

import "testing"

func TestNewFindingFillsCuratedFields(t *testing.T) {
	f, ok := NewFinding("MASTG-TEST-0242", "f-0001", "fail", "medium", "agent")
	if !ok {
		t.Fatal("MASTG-TEST-0242 should be a known entry")
	}
	if f.Masvs != "MASVS-NETWORK-2" || f.Severity != "medium" || f.Title == "" {
		t.Fatalf("curated fields not filled: %+v", f)
	}
	if f.ID != "f-0001" || f.Status != "fail" || f.Confidence != "medium" || f.Actor != "agent" {
		t.Fatalf("run-specific fields not set: %+v", f)
	}
	if f.CreatedAt == "" {
		t.Fatal("created_at should be set")
	}
}

func TestNewFindingUnknownTestID(t *testing.T) {
	if _, ok := NewFinding("MASTG-TEST-9999", "f-0001", "fail", "low", "agent"); ok {
		t.Fatal("unknown test id must not fabricate a finding")
	}
}
