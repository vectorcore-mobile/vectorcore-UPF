package session_test

import (
	"net/netip"
	"testing"
	"time"

	"vectorcore-upf/internal/smf/dataplane"
	"vectorcore-upf/internal/smf/policy"
	"vectorcore-upf/internal/smf/session"
)

func TestPut_DuplicateKeyRejected(t *testing.T) {
	// Rule C8, per TS 29.274 §7.2.1's [IMSI, EPS Bearer ID, Interface
	// type] collision key: no silent overwrite for a same-key re-attach —
	// the caller is responsible for explicitly resolving the collision
	// (Collision/Remove) first.
	m := session.NewManager()
	s1 := &session.Session{IMSI: "001010000000001", AccessType: session.AccessTypeS5S8, DefaultEBI: 5, SMFControlTEID: 1}
	if err := m.Put(s1); err != nil {
		t.Fatalf("first Put: %v", err)
	}
	s2 := &session.Session{IMSI: "001010000000001", AccessType: session.AccessTypeS5S8, DefaultEBI: 5, SMFControlTEID: 2}
	if err := m.Put(s2); err == nil {
		t.Fatal("expected error on duplicate-[IMSI,AccessType,EBI] Put, got nil")
	}
}

// TestPut_SameIMSISameAccessTypeDifferentEBICoexist is
// c1-multi-pdn-collision-key-fix.md's core proof: two PDN connections for
// one UE through the same SGW (e.g. "internet" on EBI 5 and "ims" on EBI
// 6 — the normal VoLTE case) are distinct [IMSI, EBI, Interface type]
// triplets and must coexist.
func TestPut_SameIMSISameAccessTypeDifferentEBICoexist(t *testing.T) {
	m := session.NewManager()
	imsi := "001010000000001"
	at := session.AccessTypeS5S8
	internet := &session.Session{IMSI: imsi, AccessType: at, APN: "internet", DefaultEBI: 5, SMFControlTEID: 1}
	ims := &session.Session{IMSI: imsi, AccessType: at, APN: "ims", DefaultEBI: 6, SMFControlTEID: 2}
	if err := m.Put(internet); err != nil {
		t.Fatalf("Put internet: %v", err)
	}
	if err := m.Put(ims); err != nil {
		t.Fatalf("Put ims: %v, want success — a different default EBI is not a collision", err)
	}
	if m.Len() != 2 {
		t.Fatalf("Len = %d, want 2", m.Len())
	}
	if got, ok := m.Get(imsi, at, 5); !ok || got != internet {
		t.Fatalf("Get(EBI 5) = %+v,%v, want the internet session", got, ok)
	}
	if got, ok := m.Get(imsi, at, 6); !ok || got != ims {
		t.Fatalf("Get(EBI 6) = %+v,%v, want the ims session", got, ok)
	}
	if !m.Remove(ims) {
		t.Fatal("Remove(ims) = false")
	}
	if _, ok := m.Get(imsi, at, 5); !ok {
		t.Fatal("internet session was affected by removing the ims session")
	}
}

// TestPut_SameIMSIDifferentAccessTypeCoexist is the gtpc-consolidation-
// and-collision-key-fix.md fix-up's core proof: TS 29.274 §7.2.1's
// collision key includes the Interface type — a UE may legitimately hold
// simultaneous sessions across different access types (e.g. S5/S8-C
// cellular data and S2b VoWiFi voice at the same time), even with the same
// EBI value (§7.2.1 NOTE 2: S2a/S2b EBIs are independent of S5/S8 EBIs
// and may overlap in value), without either evicting the other.
func TestPut_SameIMSIDifferentAccessTypeCoexist(t *testing.T) {
	m := session.NewManager()
	imsi := "001010000000001"
	s5s8 := &session.Session{IMSI: imsi, AccessType: session.AccessTypeS5S8, DefaultEBI: 5, SMFControlTEID: 1}
	s2b := &session.Session{IMSI: imsi, AccessType: session.AccessTypeS2B, DefaultEBI: 5, SMFControlTEID: 2}
	s2a := &session.Session{IMSI: imsi, AccessType: session.AccessTypeS2A, DefaultEBI: 5, SMFControlTEID: 3}
	for _, s := range []*session.Session{s5s8, s2b, s2a} {
		if err := m.Put(s); err != nil {
			t.Fatalf("Put %s: %v, want success — different AccessType is not a collision", s.AccessType, err)
		}
	}
	if m.Len() != 3 {
		t.Fatalf("Len = %d, want 3 (one session per AccessType, same IMSI)", m.Len())
	}
	for _, want := range []*session.Session{s5s8, s2b, s2a} {
		if got, ok := m.Get(imsi, want.AccessType, 5); !ok || got != want {
			t.Fatalf("Get(imsi, %s, 5) = %+v,%v, want %+v", want.AccessType, got, ok, want)
		}
	}

	// Removing one AccessType's session must not affect the others.
	if !m.Remove(s2b) {
		t.Fatal("Remove(s2b) = false")
	}
	if _, ok := m.Get(imsi, session.AccessTypeS2B, 5); ok {
		t.Fatal("S2b session still findable after Remove")
	}
	if _, ok := m.Get(imsi, session.AccessTypeS5S8, 5); !ok {
		t.Fatal("S5/S8-C session was affected by removing the S2b session for the same IMSI")
	}
	if _, ok := m.Get(imsi, session.AccessTypeS2A, 5); !ok {
		t.Fatal("S2a session was affected by removing the S2b session for the same IMSI")
	}
}

// TestCollision covers both TS 29.274 §7.2.1 PGW collision cases plus the
// no-collision cases: a new request's EBI hitting an existing default
// bearer (whole PDN connection), hitting an existing dedicated bearer
// (that bearer only), or hitting nothing (another EBI, or the same EBI on
// another AccessType).
func TestCollision(t *testing.T) {
	m := session.NewManager()
	imsi := "001010000000001"
	at := session.AccessTypeS5S8
	internet := &session.Session{IMSI: imsi, AccessType: at, DefaultEBI: 5, SMFControlTEID: 1}
	if err := m.Put(internet); err != nil {
		t.Fatalf("Put: %v", err)
	}
	if !m.PutDedicatedBearer(internet, session.DedicatedBearer{EBI: 7, Slot: 1}) || !m.PutDedicatedBearer(internet, session.DedicatedBearer{EBI: 8, Slot: 2}) {
		t.Fatal("PutDedicatedBearer = false")
	}
	if got, dedicated := m.Collision(imsi, at, 8); got != internet || !dedicated {
		t.Fatalf("Collision(EBI 8) = %p,%v, want internet session, dedicated-bearer hit (audit M-15: every bearer indexed)", got, dedicated)
	}

	if got, dedicated := m.Collision(imsi, at, 5); got != internet || dedicated {
		t.Fatalf("Collision(EBI 5) = %p,%v, want internet session, default-bearer hit", got, dedicated)
	}
	if got, dedicated := m.Collision(imsi, at, 7); got != internet || !dedicated {
		t.Fatalf("Collision(EBI 7) = %p,%v, want internet session, dedicated-bearer hit", got, dedicated)
	}
	if got, _ := m.Collision(imsi, at, 6); got != nil {
		t.Fatalf("Collision(EBI 6) = %+v, want none — a new APN's EBI is not a collision", got)
	}
	if got, _ := m.Collision(imsi, session.AccessTypeS2B, 5); got != nil {
		t.Fatalf("Collision(S2b, EBI 5) = %+v, want none — S2b EBIs are independent of S5/S8 (§7.2.1 NOTE 2)", got)
	}

	// Removing a dedicated bearer removes its collision entry only.
	if _, ok := m.RemoveDedicatedBearer(internet, 7); !ok {
		t.Fatal("RemoveDedicatedBearer(7) = false")
	}
	if got, _ := m.Collision(imsi, at, 7); got != nil {
		t.Fatalf("Collision(EBI 7) after removal = %+v, want none", got)
	}
	if got, _ := m.Collision(imsi, at, 8); got != internet {
		t.Fatal("Collision(EBI 8) lost with EBI 7's removal")
	}
	// Removing the session removes its dedicated-bearer entries too.
	m.Remove(internet)
	if got, _ := m.Collision(imsi, at, 8); got != nil {
		t.Fatalf("Collision(EBI 8) after Remove = %+v, want none", got)
	}
}

// TestDedicatedBearers_PutReplaceRemove (audit M-15): bearers are kept
// by EBI, a Put with an existing EBI replaces it, and readers get deep
// copies.
func TestDedicatedBearers_PutReplaceRemove(t *testing.T) {
	m := session.NewManager()
	sess := &session.Session{IMSI: "001010000000001", AccessType: session.AccessTypeS5S8, DefaultEBI: 5, SMFControlTEID: 1}
	if err := m.Put(sess); err != nil {
		t.Fatalf("Put: %v", err)
	}
	voice := session.DedicatedBearer{EBI: 6, Slot: 1, QCI: 1, Rules: []session.BoundRule{{Rule: policy.DynamicRule{Name: "voice"}, FilterIDs: []uint8{1}, Precedences: []uint8{10}}}}
	if !m.PutDedicatedBearer(sess, voice) || !m.PutDedicatedBearer(sess, session.DedicatedBearer{EBI: 7, Slot: 2, QCI: 2}) {
		t.Fatal("PutDedicatedBearer = false")
	}
	voice.GBRUL = 64
	m.PutDedicatedBearer(sess, voice)
	got := m.DedicatedBearers(sess)
	if len(got) != 2 {
		t.Fatalf("%d bearers, want 2 (a Put with an existing EBI replaces it)", len(got))
	}
	b, ok := m.DedicatedBearer(sess, 6)
	if !ok || b.GBRUL != 64 || b.Rules[0].Rule.Name != "voice" {
		t.Fatalf("DedicatedBearer(6) = %+v, %v", b, ok)
	}
	b.Rules[0].FilterIDs[0] = 9
	if again, _ := m.DedicatedBearer(sess, 6); again.Rules[0].FilterIDs[0] != 1 {
		t.Fatal("DedicatedBearer returned shared state")
	}
	if all := m.All(); all[0].DedicatedBearers[0].Rules[0].FilterIDs[0] != 1 || len(all[0].DedicatedBearers) != 2 {
		t.Fatal("All did not copy the bearers")
	}
	if _, ok := m.RemoveDedicatedBearer(sess, 6); !ok {
		t.Fatal("RemoveDedicatedBearer(6) = false")
	}
	if _, ok := m.RemoveDedicatedBearer(sess, 6); ok {
		t.Fatal("RemoveDedicatedBearer(6) twice = true")
	}
	if got := m.DedicatedBearers(sess); len(got) != 1 || got[0].EBI != 7 {
		t.Fatalf("bearers after removal = %+v", got)
	}
}

// TestPutDedicatedBearer_StaleSessionRejected: a dedicated-bearer result
// arriving for a session that has since been evicted (re-attach raced the
// Create Bearer exchange) must not be recorded, on either the stale
// session or its replacement.
func TestPutDedicatedBearer_StaleSessionRejected(t *testing.T) {
	m := session.NewManager()
	old := &session.Session{IMSI: "001010000000001", AccessType: session.AccessTypeS5S8, DefaultEBI: 5, SMFControlTEID: 1}
	if err := m.Put(old); err != nil {
		t.Fatalf("Put: %v", err)
	}
	m.Remove(old)
	replacement := &session.Session{IMSI: "001010000000001", AccessType: session.AccessTypeS5S8, DefaultEBI: 5, SMFControlTEID: 2}
	if err := m.Put(replacement); err != nil {
		t.Fatalf("Put replacement: %v", err)
	}
	if m.PutDedicatedBearer(old, session.DedicatedBearer{EBI: 6}) {
		t.Fatal("PutDedicatedBearer on an evicted session = true, want false")
	}
	if got, _ := m.Collision("001010000000001", session.AccessTypeS5S8, 6); got != nil {
		t.Fatalf("stale dedicated bearer leaked into the collision index: %+v", got)
	}
}

// TestRemove_IdentityChecked: Remove of a session that has already been
// replaced under the same key must not remove the replacement (a Delete
// Session Request racing a same-EBI re-attach).
func TestRemove_IdentityChecked(t *testing.T) {
	m := session.NewManager()
	at := session.AccessTypeS5S8
	s1 := &session.Session{IMSI: "001010000000001", AccessType: at, DefaultEBI: 5, SMFControlTEID: 1}
	if err := m.Put(s1); err != nil {
		t.Fatalf("Put: %v", err)
	}
	if !m.Remove(s1) {
		t.Fatal("first Remove = false, want true")
	}
	if m.Remove(s1) {
		t.Fatal("second Remove of the same session = true, want false")
	}
	s2 := &session.Session{IMSI: "001010000000001", AccessType: at, DefaultEBI: 5, SMFControlTEID: 2}
	if err := m.Put(s2); err != nil {
		t.Fatalf("Put after Remove: %v", err)
	}
	if m.Remove(s1) {
		t.Fatal("Remove(s1) after s2 took its key = true, want false")
	}
	if got, ok := m.Get("001010000000001", at, 5); !ok || got != s2 {
		t.Fatalf("Get = %+v,%v, want the replacement session untouched", got, ok)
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

func TestRemove_RemovesBothIndices(t *testing.T) {
	m := session.NewManager()
	at := session.AccessTypeS5S8
	s := &session.Session{IMSI: "001010000000001", AccessType: at, SMFControlTEID: 7}
	if err := m.Put(s); err != nil {
		t.Fatalf("Put: %v", err)
	}
	m.Remove(s)
	if _, ok := m.Get("001010000000001", at, 0); ok {
		t.Fatal("session still findable by IMSI after Remove")
	}
	if _, ok := m.GetByTEID(7); ok {
		t.Fatal("session still findable by TEID after Remove")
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

func TestRemove_RemovesCPSEIDIndex(t *testing.T) {
	m := session.NewManager()
	at := session.AccessTypeS5S8
	s := &session.Session{IMSI: "001010000000001", AccessType: at, UPFProvisioned: dataplane.Provisioned{CPSEID: 0xC0FFEE}}
	if err := m.Put(s); err != nil {
		t.Fatalf("Put: %v", err)
	}
	m.Remove(s)
	if _, ok := m.GetByCPSEID(0xC0FFEE); ok {
		t.Fatal("session still findable by CPSEID after Remove")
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
	got, _ := m.Get("001010000000001", session.AccessTypeS5S8, 0)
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

// TestHandoverTransfer (audit M-2): an S2b PDN connection is found as the
// handover source for an S5/S8 request with the same IMSI and APN (not for
// another APN, another IMSI, or another S2b request); TransferPDN moves
// the Gx and CP-SEID indexes and the Gy request number to the new
// session; the old session stays addressable by its control TEID, cannot
// be transferred twice, and its later Remove leaves the new session's
// indexes alone.
func TestHandoverTransfer(t *testing.T) {
	m := session.NewManager()
	old := &session.Session{
		IMSI: "001010000000001", APN: "ims", AccessType: session.AccessTypeS2B, DefaultEBI: 5,
		SMFControlTEID: 100, GxSessionID: "gx-1", GyCCRequestNumber: 7,
		UPFProvisioned: dataplane.Provisioned{SEID: 9, CPSEID: 9},
	}
	if err := m.Put(old); err != nil {
		t.Fatalf("Put: %v", err)
	}
	if m.FindHandoverSource("001010000000001", "ims", session.AccessTypeS2B) != nil {
		t.Fatal("S2b request found an S2b source (same kind of access)")
	}
	if m.FindHandoverSource("001010000000001", "internet", session.AccessTypeS5S8) != nil {
		t.Fatal("source found for another APN")
	}
	if m.FindHandoverSource("001010000000002", "ims", session.AccessTypeS5S8) != nil {
		t.Fatal("source found for another IMSI")
	}
	if got := m.FindHandoverSource("001010000000001", "ims", session.AccessTypeS5S8); got != old {
		t.Fatalf("FindHandoverSource = %v, want the S2b session", got)
	}

	nw := &session.Session{
		IMSI: "001010000000001", APN: "ims", AccessType: session.AccessTypeS5S8, DefaultEBI: 6,
		SMFControlTEID: 200, GxSessionID: "gx-1",
		UPFProvisioned: dataplane.Provisioned{SEID: 9, CPSEID: 9, UplinkPDRID: 5},
	}
	if err := m.TransferPDN(old, nw); err != nil {
		t.Fatalf("TransferPDN: %v", err)
	}
	if !m.HandedOver(old) || m.HandedOver(nw) {
		t.Fatal("handedOver flags wrong after transfer")
	}
	if s, _ := m.GetByGxSessionID("gx-1"); s != nw {
		t.Fatal("Gx index not moved to the new session")
	}
	if s, _ := m.GetByCPSEID(9); s != nw {
		t.Fatal("CP-SEID index not moved to the new session")
	}
	if s, _ := m.GetByTEID(100); s != old {
		t.Fatal("old session no longer addressable by its control TEID")
	}
	if n := m.NextGyCCRequestNumber(nw); n != 7 {
		t.Fatalf("new session's Gy request number = %d, want 7 (continued)", n)
	}
	if m.FindHandoverSource("001010000000001", "ims", session.AccessTypeS5S8) != nil {
		t.Fatal("a handed-over session was offered as a source again")
	}
	if err := m.TransferPDN(old, &session.Session{IMSI: "001010000000001", AccessType: session.AccessTypeS2A, DefaultEBI: 5}); err == nil {
		t.Fatal("second transfer of the same session succeeded")
	}

	if !m.Remove(old) {
		t.Fatal("Remove(old) = false")
	}
	if s, ok := m.GetByGxSessionID("gx-1"); !ok || s != nw {
		t.Fatal("removing the old session dropped the new session's Gx index")
	}
	if s, ok := m.GetByCPSEID(9); !ok || s != nw {
		t.Fatal("removing the old session dropped the new session's CP-SEID index")
	}
	if _, ok := m.GetByTEID(100); ok {
		t.Fatal("old control TEID still indexed after Remove")
	}
}

// TestRemoveWhere (audit H-1): removes exactly the matching sessions from
// every index, and returns the live sessions — not All's copies, which
// Remove would not recognise.
func TestRemoveWhere(t *testing.T) {
	m := session.NewManager()
	peerA := netip.MustParseAddr("10.1.1.1")
	a1 := &session.Session{IMSI: "001010000000001", AccessType: session.AccessTypeS5S8, DefaultEBI: 5, SMFControlTEID: 1, SGWControlFTEID: session.FTEID{TEID: 1, IPv4: peerA}}
	a2 := &session.Session{IMSI: "001010000000002", AccessType: session.AccessTypeS5S8, DefaultEBI: 5, SMFControlTEID: 2, SGWControlFTEID: session.FTEID{TEID: 2, IPv4: peerA}}
	b := &session.Session{IMSI: "001010000000003", AccessType: session.AccessTypeS5S8, DefaultEBI: 5, SMFControlTEID: 3, SGWControlFTEID: session.FTEID{TEID: 3, IPv4: netip.MustParseAddr("10.2.2.2")}}
	for _, s := range []*session.Session{a1, a2, b} {
		if err := m.Put(s); err != nil {
			t.Fatalf("Put: %v", err)
		}
	}
	gone := m.RemoveWhere(func(s *session.Session) bool { return s.SGWControlFTEID.IPv4 == peerA })
	if len(gone) != 2 || (gone[0] != a1 && gone[0] != a2) || (gone[1] != a1 && gone[1] != a2) || gone[0] == gone[1] {
		t.Fatalf("RemoveWhere returned %v, want the live a1 and a2", gone)
	}
	if m.Len() != 1 {
		t.Fatalf("Len = %d, want 1", m.Len())
	}
	if _, ok := m.GetByTEID(1); ok {
		t.Fatal("removed session still indexed by control TEID")
	}
	if _, ok := m.GetByTEID(3); !ok {
		t.Fatal("unmatched session removed")
	}
	if m.Remove(a1) {
		t.Fatal("Remove found a session RemoveWhere already removed")
	}
}

// Audit M-1: RelocateSGW marks an SGW relocation only when the control
// F-TEID changes (TS 29.274 Table 7.2.7-1: the same value "should
// interpret this to mean that the SGW has not changed"), and refuses a
// session that is no longer active.
func TestRelocateSGW(t *testing.T) {
	m := session.NewManager()
	old := session.FTEID{TEID: 0x10, IPv4: netip.MustParseAddr("10.1.1.1")}
	s := &session.Session{IMSI: "001010000000001", DefaultEBI: 5, SMFControlTEID: 1, SGWControlFTEID: old}
	if err := m.Put(s); err != nil {
		t.Fatal(err)
	}
	if !m.RelocateSGW(s, &old, nil) || m.SGWRelocated(s) {
		t.Fatal("same Sender F-TEID marked as a relocation")
	}
	up := session.FTEID{TEID: 0x30, IPv4: netip.MustParseAddr("10.2.2.3")}
	if !m.RelocateSGW(s, nil, &up) || m.SGWRelocated(s) || m.All()[0].SGWUserPlaneFTEID != up {
		t.Fatal("user-plane-only update: want the new SGW-U F-TEID and no relocation")
	}
	moved := session.FTEID{TEID: 0x20, IPv4: netip.MustParseAddr("10.2.2.2")}
	if !m.RelocateSGW(s, &moved, nil) || !m.SGWRelocated(s) || m.SGWControl(s) != moved {
		t.Fatalf("relocation: control %+v, relocated %v", m.SGWControl(s), m.SGWRelocated(s))
	}
	m.Remove(s)
	if m.RelocateSGW(s, &old, nil) || m.SGWControl(s) != moved {
		t.Fatal("RelocateSGW changed a removed session")
	}
}

// Audit M-1: Secondary RAT totals accumulate per RAT Type, and All hands
// out copies.
func TestRecordSecondaryRATUsage(t *testing.T) {
	m := session.NewManager()
	s := &session.Session{IMSI: "001010000000001", DefaultEBI: 5, SMFControlTEID: 1}
	if err := m.Put(s); err != nil {
		t.Fatal(err)
	}
	t0 := time.Date(2026, 10, 30, 0, 0, 0, 0, time.UTC)
	m.RecordSecondaryRATUsage(s, 0, 100, 1000, t0)
	m.RecordSecondaryRATUsage(s, 0, 1, 10, t0.Add(-time.Minute))
	m.RecordSecondaryRATUsage(s, 1, 7, 70, t0)
	got := m.SecondaryRATUsageOf(s)
	want := []session.SecondaryRATUsage{
		{RATType: 0, UL: 101, DL: 1010, Reports: 2, LastEnd: t0},
		{RATType: 1, UL: 7, DL: 70, Reports: 1, LastEnd: t0},
	}
	if len(got) != 2 || got[0] != want[0] || got[1] != want[1] {
		t.Fatalf("totals %+v, want %+v", got, want)
	}
	cp := m.All()[0]
	cp.SecondaryRATUsage[0].UL = 0
	if m.SecondaryRATUsageOf(s)[0].UL != 101 {
		t.Fatal("All shares the Secondary RAT slice with the live session")
	}
	m.Remove(s)
	if m.RecordSecondaryRATUsage(s, 0, 1, 1, t0) {
		t.Fatal("recorded on a removed session")
	}
}

// TestBindingState (audit M-15/M-16): one binding run per session, a
// change during a run asks for another pass; PCC rules install (replace
// by name) and remove, and a changed rule loses its failed mark; no
// bearer is recorded on a handed-over session (audit F-16), and the PCC
// rules and APN-AMBR move with the PDN connection.
func TestBindingState(t *testing.T) {
	m := session.NewManager()
	s := &session.Session{IMSI: "001010000000001", DefaultEBI: 5, SMFControlTEID: 1}
	if err := m.Put(s); err != nil {
		t.Fatal(err)
	}
	if !m.StartBinding(s) {
		t.Fatal("first StartBinding refused")
	}
	for i := 0; i < 2; i++ {
		if m.StartBinding(s) {
			t.Fatal("second run allowed while one is in progress")
		}
	}
	if !m.BindingDone(s) {
		t.Fatal("a change during the run did not ask for another pass")
	}
	if m.BindingDone(s) {
		t.Fatal("a second pass asked for without a new change")
	}
	if !m.StartBinding(s) {
		t.Fatal("StartBinding refused after the run ended")
	}
	m.BindingDone(s)

	voice := policy.DynamicRule{Name: "voice", HasQoS: true, QCI: 1}
	if !m.UpdatePCCRules(s, []policy.DynamicRule{voice, {Name: "video"}}, nil) {
		t.Fatal("install reported no change")
	}
	m.FailRules(s, "voice", "unknown")
	rules, failed := m.PCCRules(s)
	if len(rules) != 2 || !failed["voice"] || failed["unknown"] {
		t.Fatalf("rules %v failed %v", rules, failed)
	}
	voice.GBRULKbps = 64
	m.UpdatePCCRules(s, []policy.DynamicRule{voice}, []string{"video", "absent"})
	rules, failed = m.PCCRules(s)
	if len(rules) != 1 || rules[0].GBRULKbps != 64 || failed["voice"] {
		t.Fatalf("after modify/remove: rules %+v failed %v", rules, failed)
	}
	if m.UpdatePCCRules(s, nil, []string{"absent"}) {
		t.Fatal("removing an unknown rule reported a change")
	}

	s.SetInitialAPNAMBR(&policy.AMBR{UL: 100, DL: 200})
	if m.WantAPNAMBR(s, policy.AMBR{UL: 100, DL: 200}) {
		t.Fatal("the APN-AMBR in force reported as a change")
	}
	if !m.WantAPNAMBR(s, policy.AMBR{UL: 300, DL: 400}) {
		t.Fatal("a new APN-AMBR not reported")
	}
	m.AppliedAPNAMBR(s, policy.AMBR{UL: 300, DL: 400}, false)
	if cur, want := m.APNAMBR(s); cur.UL != 100 || want != nil {
		t.Fatalf("after a refused change: current %+v want %+v; want the old value kept and nothing pending", cur, want)
	}
	m.WantAPNAMBR(s, policy.AMBR{UL: 300, DL: 400})
	m.AppliedAPNAMBR(s, policy.AMBR{UL: 300, DL: 400}, true)
	if cur, _ := m.APNAMBR(s); cur.UL != 300 {
		t.Fatalf("after an accepted change: current %+v", cur)
	}

	nw := &session.Session{IMSI: "001010000000001", AccessType: session.AccessTypeS2B, DefaultEBI: 5, SMFControlTEID: 2}
	if err := m.TransferPDN(s, nw); err != nil {
		t.Fatal(err)
	}
	if m.PutDedicatedBearer(s, session.DedicatedBearer{EBI: 6}) {
		t.Fatal("dedicated bearer recorded on a handed-over session")
	}
	if rules, _ := m.PCCRules(nw); len(rules) != 1 || rules[0].Name != "voice" {
		t.Fatalf("PCC rules did not move with the PDN connection: %+v", rules)
	}
	if rules, _ := m.PCCRules(s); len(rules) != 0 {
		t.Fatalf("handed-over session kept PCC rules: %+v", rules)
	}
	if cur, _ := m.APNAMBR(nw); cur == nil || cur.UL != 300 {
		t.Fatalf("APN-AMBR did not move: %+v", cur)
	}
}
