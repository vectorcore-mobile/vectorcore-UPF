package session_test

import (
	"testing"

	"vectorcore-upf/internal/smf/session"
)

func TestPut_DuplicateIMSIRejected(t *testing.T) {
	// Rule C8: no silent overwrite — Put must fail if the IMSI already
	// has an active session; the caller is responsible for explicitly
	// Delete-ing the prior session first.
	m := session.NewManager()
	s1 := &session.Session{IMSI: "001010000000001", SMFControlTEID: 1}
	if err := m.Put(s1); err != nil {
		t.Fatalf("first Put: %v", err)
	}
	s2 := &session.Session{IMSI: "001010000000001", SMFControlTEID: 2}
	if err := m.Put(s2); err == nil {
		t.Fatal("expected error on duplicate-IMSI Put, got nil")
	}
}

func TestDelete_ThenPut_Succeeds(t *testing.T) {
	m := session.NewManager()
	s1 := &session.Session{IMSI: "001010000000001", SMFControlTEID: 1}
	if err := m.Put(s1); err != nil {
		t.Fatalf("Put: %v", err)
	}
	old, ok := m.Delete("001010000000001")
	if !ok || old.SMFControlTEID != 1 {
		t.Fatalf("Delete = %+v,%v want the original session", old, ok)
	}
	s2 := &session.Session{IMSI: "001010000000001", SMFControlTEID: 2}
	if err := m.Put(s2); err != nil {
		t.Fatalf("Put after Delete: %v", err)
	}
	got, ok := m.Get("001010000000001")
	if !ok || got.SMFControlTEID != 2 {
		t.Fatalf("Get = %+v,%v want the replacement session", got, ok)
	}
}

func TestGetByTEID_IndexedBySMFControlTEID(t *testing.T) {
	m := session.NewManager()
	s := &session.Session{IMSI: "001010000000001", SMFControlTEID: 42}
	if err := m.Put(s); err != nil {
		t.Fatalf("Put: %v", err)
	}
	got, ok := m.GetByTEID(42)
	if !ok || got.IMSI != "001010000000001" {
		t.Fatalf("GetByTEID(42) = %+v,%v", got, ok)
	}
	if _, ok := m.GetByTEID(99); ok {
		t.Fatal("GetByTEID(99) should not find anything")
	}
}

func TestDelete_RemovesBothIndices(t *testing.T) {
	m := session.NewManager()
	s := &session.Session{IMSI: "001010000000001", SMFControlTEID: 7}
	if err := m.Put(s); err != nil {
		t.Fatalf("Put: %v", err)
	}
	m.Delete("001010000000001")
	if _, ok := m.Get("001010000000001"); ok {
		t.Fatal("session still findable by IMSI after Delete")
	}
	if _, ok := m.GetByTEID(7); ok {
		t.Fatal("session still findable by TEID after Delete")
	}
}

func TestLen(t *testing.T) {
	m := session.NewManager()
	if m.Len() != 0 {
		t.Fatalf("Len = %d, want 0", m.Len())
	}
	_ = m.Put(&session.Session{IMSI: "1", SMFControlTEID: 1})
	_ = m.Put(&session.Session{IMSI: "2", SMFControlTEID: 2})
	if m.Len() != 2 {
		t.Fatalf("Len = %d, want 2", m.Len())
	}
}
