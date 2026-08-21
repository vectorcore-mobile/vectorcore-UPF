package session_test

import (
	"testing"

	"vectorcore-upf/internal/smf/dataplane"
	"vectorcore-upf/internal/smf/session"
)

func TestPut_DuplicateIMSISameAccessTypeRejected(t *testing.T) {
	// Rule C8, per TS 29.274 §7.2.1's [IMSI, EPS Bearer ID, Interface
	// type] collision key: no silent overwrite for a same-access-type
	// re-attach — the caller is responsible for explicitly Delete-ing the
	// prior session first.
	m := session.NewManager()
	s1 := &session.Session{IMSI: "001010000000001", AccessType: session.AccessTypeS5S8, SMFControlTEID: 1}
	if err := m.Put(s1); err != nil {
		t.Fatalf("first Put: %v", err)
	}
	s2 := &session.Session{IMSI: "001010000000001", AccessType: session.AccessTypeS5S8, SMFControlTEID: 2}
	if err := m.Put(s2); err == nil {
		t.Fatal("expected error on duplicate-[IMSI,AccessType] Put, got nil")
	}
}

// TestPut_SameIMSIDifferentAccessTypeCoexist is the gtpc-consolidation-
// and-collision-key-fix.md fix-up's core proof: TS 29.274 §7.2.1's
// collision key is [IMSI, EPS Bearer ID, Interface type], not IMSI alone
// — a UE may legitimately hold simultaneous sessions across different
// access types (e.g. S5/S8-C cellular data and S2b VoWiFi voice at the
// same time) without either evicting the other.
func TestPut_SameIMSIDifferentAccessTypeCoexist(t *testing.T) {
	m := session.NewManager()
	imsi := "001010000000001"
	s5s8 := &session.Session{IMSI: imsi, AccessType: session.AccessTypeS5S8, SMFControlTEID: 1}
	if err := m.Put(s5s8); err != nil {
		t.Fatalf("Put S5/S8-C: %v", err)
	}
	s2b := &session.Session{IMSI: imsi, AccessType: session.AccessTypeS2B, SMFControlTEID: 2}
	if err := m.Put(s2b); err != nil {
		t.Fatalf("Put S2b for the same IMSI: %v, want success — different AccessType is not a collision", err)
	}
	s2a := &session.Session{IMSI: imsi, AccessType: session.AccessTypeS2A, SMFControlTEID: 3}
	if err := m.Put(s2a); err != nil {
		t.Fatalf("Put S2a for the same IMSI: %v, want success", err)
	}
	if m.Len() != 3 {
		t.Fatalf("Len = %d, want 3 (one session per AccessType, same IMSI)", m.Len())
	}
	got, ok := m.Get(imsi, session.AccessTypeS5S8)
	if !ok || got.SMFControlTEID != 1 {
		t.Fatalf("Get(imsi, S5S8) = %+v,%v, want the S5/S8-C session", got, ok)
	}
	got, ok = m.Get(imsi, session.AccessTypeS2B)
	if !ok || got.SMFControlTEID != 2 {
		t.Fatalf("Get(imsi, S2B) = %+v,%v, want the S2b session", got, ok)
	}
	got, ok = m.Get(imsi, session.AccessTypeS2A)
	if !ok || got.SMFControlTEID != 3 {
		t.Fatalf("Get(imsi, S2A) = %+v,%v, want the S2a session", got, ok)
	}

	// Deleting one AccessType's session must not affect the others.
	deleted, ok := m.Delete(imsi, session.AccessTypeS2B)
	if !ok || deleted.SMFControlTEID != 2 {
		t.Fatalf("Delete(imsi, S2B) = %+v,%v, want the S2b session", deleted, ok)
	}
	if _, ok := m.Get(imsi, session.AccessTypeS2B); ok {
		t.Fatal("S2b session still findable after Delete")
	}
	if _, ok := m.Get(imsi, session.AccessTypeS5S8); !ok {
		t.Fatal("S5/S8-C session was affected by deleting the S2b session for the same IMSI")
	}
	if _, ok := m.Get(imsi, session.AccessTypeS2A); !ok {
		t.Fatal("S2a session was affected by deleting the S2b session for the same IMSI")
	}
}

// TestDedicatedBearer_TracksGxRuleNameAcrossSetAndClear (Stage C Phase
// 9b) — the Manager.DedicatedBearer accessor (synchronized against
// SetDedicatedBearer for cross-goroutine callers like
// internal/smf/gtpc.Handler.HandleReAuth) must see GxRuleName so a later
// Charging-Rule-Remove can correlate to "tear down this dedicated
// bearer", and must return nil after the bearer is cleared.
func TestDedicatedBearer_TracksGxRuleNameAcrossSetAndClear(t *testing.T) {
	m := session.NewManager()
	imsi := "001010000000001"
	at := session.AccessTypeS5S8
	if err := m.Put(&session.Session{IMSI: imsi, AccessType: at, SMFControlTEID: 1}); err != nil {
		t.Fatalf("Put: %v", err)
	}
	if db := m.DedicatedBearer(imsi, at); db != nil {
		t.Fatalf("DedicatedBearer before Set = %+v, want nil", db)
	}
	if !m.SetDedicatedBearer(imsi, at, &session.DedicatedBearer{EBI: 6, QCI: 1, GxRuleName: "voice-qci1"}) {
		t.Fatal("SetDedicatedBearer returned false for an existing session")
	}
	db := m.DedicatedBearer(imsi, at)
	if db == nil || db.GxRuleName != "voice-qci1" || db.EBI != 6 {
		t.Fatalf("DedicatedBearer after Set = %+v, want {EBI:6 GxRuleName:voice-qci1}", db)
	}
	if !m.SetDedicatedBearer(imsi, at, nil) {
		t.Fatal("SetDedicatedBearer(nil) returned false for an existing session")
	}
	if db := m.DedicatedBearer(imsi, at); db != nil {
		t.Fatalf("DedicatedBearer after clear = %+v, want nil", db)
	}
	if db := m.DedicatedBearer("no-such-imsi", at); db != nil {
		t.Fatalf("DedicatedBearer for unknown IMSI = %+v, want nil", db)
	}
	// A dedicated bearer set for one AccessType must not leak into a
	// lookup keyed by a different AccessType for the same IMSI.
	if err := m.Put(&session.Session{IMSI: imsi, AccessType: session.AccessTypeS2B, SMFControlTEID: 2}); err != nil {
		t.Fatalf("Put S2b session: %v", err)
	}
	if db := m.DedicatedBearer(imsi, session.AccessTypeS2B); db != nil {
		t.Fatalf("DedicatedBearer(imsi, S2B) = %+v, want nil — S5/S8-C's dedicated bearer state must not leak across AccessType", db)
	}
}

func TestDelete_ThenPut_Succeeds(t *testing.T) {
	m := session.NewManager()
	at := session.AccessTypeS5S8
	s1 := &session.Session{IMSI: "001010000000001", AccessType: at, SMFControlTEID: 1}
	if err := m.Put(s1); err != nil {
		t.Fatalf("Put: %v", err)
	}
	old, ok := m.Delete("001010000000001", at)
	if !ok || old.SMFControlTEID != 1 {
		t.Fatalf("Delete = %+v,%v want the original session", old, ok)
	}
	s2 := &session.Session{IMSI: "001010000000001", AccessType: at, SMFControlTEID: 2}
	if err := m.Put(s2); err != nil {
		t.Fatalf("Put after Delete: %v", err)
	}
	got, ok := m.Get("001010000000001", at)
	if !ok || got.SMFControlTEID != 2 {
		t.Fatalf("Get = %+v,%v want the replacement session", got, ok)
	}
}

func TestGetByTEID_IndexedBySMFControlTEID(t *testing.T) {
	m := session.NewManager()
	s := &session.Session{IMSI: "001010000000001", AccessType: session.AccessTypeS5S8, SMFControlTEID: 42}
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
	at := session.AccessTypeS5S8
	s := &session.Session{IMSI: "001010000000001", AccessType: at, SMFControlTEID: 7}
	if err := m.Put(s); err != nil {
		t.Fatalf("Put: %v", err)
	}
	m.Delete("001010000000001", at)
	if _, ok := m.Get("001010000000001", at); ok {
		t.Fatal("session still findable by IMSI after Delete")
	}
	if _, ok := m.GetByTEID(7); ok {
		t.Fatal("session still findable by TEID after Delete")
	}
}

// TestGetByCPSEID_IndexedByUPFProvisionedCPSEID (Stage C Phase 10b) proves
// the CP-SEID index so internal/smf/pfcpclient.ReportHandler's cpSEID
// parameter can be correlated back to a session — see
// dataplane.Provisioned.CPSEID's doc comment for why this exists. Global
// across every AccessType (SEIDs are already unique regardless).
func TestGetByCPSEID_IndexedByUPFProvisionedCPSEID(t *testing.T) {
	m := session.NewManager()
	s := &session.Session{IMSI: "001010000000001", AccessType: session.AccessTypeS5S8, UPFProvisioned: dataplane.Provisioned{CPSEID: 0xC0FFEE}}
	if err := m.Put(s); err != nil {
		t.Fatalf("Put: %v", err)
	}
	got, ok := m.GetByCPSEID(0xC0FFEE)
	if !ok || got.IMSI != "001010000000001" {
		t.Fatalf("GetByCPSEID(0xC0FFEE) = %+v,%v", got, ok)
	}
	if _, ok := m.GetByCPSEID(0x1234); ok {
		t.Fatal("GetByCPSEID(0x1234) should not find anything")
	}
}

// TestGetByCPSEID_ZeroValueNotIndexed proves a session with no CP-SEID set
// (e.g. one provisioned before Stage C Phase 10b added CPSEID, or created
// via a test double that never sets it) is simply absent from the index
// rather than colliding with any other zero-valued session — mirrors
// GxSessionID's own "empty string means absent, not indexed" behavior.
func TestGetByCPSEID_ZeroValueNotIndexed(t *testing.T) {
	m := session.NewManager()
	s1 := &session.Session{IMSI: "001010000000001", AccessType: session.AccessTypeS5S8}
	s2 := &session.Session{IMSI: "001010000000002", AccessType: session.AccessTypeS5S8}
	if err := m.Put(s1); err != nil {
		t.Fatalf("Put s1: %v", err)
	}
	if err := m.Put(s2); err != nil {
		t.Fatalf("Put s2: %v", err)
	}
	if _, ok := m.GetByCPSEID(0); ok {
		t.Fatal("GetByCPSEID(0) should not find anything — CPSEID 0 must never be indexed")
	}
}

func TestDelete_RemovesCPSEIDIndex(t *testing.T) {
	m := session.NewManager()
	at := session.AccessTypeS5S8
	s := &session.Session{IMSI: "001010000000001", AccessType: at, UPFProvisioned: dataplane.Provisioned{CPSEID: 0xC0FFEE}}
	if err := m.Put(s); err != nil {
		t.Fatalf("Put: %v", err)
	}
	m.Delete("001010000000001", at)
	if _, ok := m.GetByCPSEID(0xC0FFEE); ok {
		t.Fatal("session still findable by CPSEID after Delete")
	}
}

func TestAll_ReturnsIndependentCopies(t *testing.T) {
	m := session.NewManager()
	s := &session.Session{IMSI: "001010000000001", AccessType: session.AccessTypeS5S8, SMFControlTEID: 1, APN: "internet"}
	if err := m.Put(s); err != nil {
		t.Fatalf("Put: %v", err)
	}
	all := m.All()
	if len(all) != 1 || all[0].IMSI != "001010000000001" {
		t.Fatalf("All = %+v, want one session for the put IMSI", all)
	}
	// Mutating the returned copy must not affect the manager's own state —
	// All()'s doc comment promises an independent snapshot, not a live view.
	all[0].APN = "mutated"
	got, _ := m.Get("001010000000001", session.AccessTypeS5S8)
	if got.APN != "internet" {
		t.Fatalf("manager state mutated via All() result: APN = %q, want unaffected %q", got.APN, "internet")
	}
}

func TestAll_EmptyManager(t *testing.T) {
	m := session.NewManager()
	if all := m.All(); len(all) != 0 {
		t.Fatalf("All = %+v, want empty", all)
	}
}

func TestLen(t *testing.T) {
	m := session.NewManager()
	if m.Len() != 0 {
		t.Fatalf("Len = %d, want 0", m.Len())
	}
	_ = m.Put(&session.Session{IMSI: "1", AccessType: session.AccessTypeS5S8, SMFControlTEID: 1})
	_ = m.Put(&session.Session{IMSI: "2", AccessType: session.AccessTypeS5S8, SMFControlTEID: 2})
	if m.Len() != 2 {
		t.Fatalf("Len = %d, want 2", m.Len())
	}
}

func TestAccessType_String(t *testing.T) {
	cases := map[session.AccessType]string{
		session.AccessTypeS5S8: "S5/S8-C",
		session.AccessTypeS2B:  "S2b",
		session.AccessTypeS2A:  "S2a",
	}
	for at, want := range cases {
		if got := at.String(); got != want {
			t.Errorf("AccessType(%d).String() = %q, want %q", at, got, want)
		}
	}
}
