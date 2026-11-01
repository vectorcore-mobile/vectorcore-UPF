package pfcpserver

import (
	"errors"
	"sync"
	"testing"

	"vectorcore-upf/internal/pfcp/ie"
	"vectorcore-upf/internal/pfcp/message"
	"vectorcore-upf/internal/upf/seid"
	"vectorcore-upf/internal/upf/teid"
)

// stubCompiler is a DataplaneCompiler double whose Install/Update can be
// made to fail, recording every snapshot it is given.
type stubCompiler struct {
	mu         sync.Mutex
	installErr error
	updateErrs []error // consumed one per UpdateSession call; nil = succeed
	installed  []*Session
	updated    []*Session
	removed    []uint64
}

func (c *stubCompiler) InstallSession(s *Session) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.installed = append(c.installed, s)
	return c.installErr
}

func (c *stubCompiler) UpdateSession(s *Session) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.updated = append(c.updated, s)
	if len(c.updateErrs) == 0 {
		return nil
	}
	err := c.updateErrs[0]
	c.updateErrs = c.updateErrs[1:]
	return err
}

func (c *stubCompiler) RemoveSession(s *Session) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.removed = append(c.removed, s.UPSEID)
	return nil
}

func teidInUse(a *teid.Allocator, t uint32) bool { return a.InUse(t) }

func seidInUse(a *seid.Allocator, s uint64) bool {
	if a.Reserve(s) {
		a.Free(s)
		return false
	}
	return true
}

// establishDefault establishes uplink PDR 1 (CHOOSE TEID) / FAR 1 and
// returns the response.
func establishDefault(t *testing.T, h *testHarness) *message.SessionEstablishmentResponse {
	t.Helper()
	return establish(t, h, 0xC0FFEE, []*ie.IE{uplinkPDR()}, []*ie.IE{uplinkFAR()})
}

func modify(t *testing.T, h *testHarness, upSEID uint64, p message.SessionModificationRequestParams) *message.SessionModificationResponse {
	t.Helper()
	raw, err := message.MarshalSessionModificationRequestFull(h.client.AllocSeq(), upSEID, p)
	if err != nil {
		t.Fatalf("MarshalSessionModificationRequestFull: %v", err)
	}
	resp, err := message.ParseSessionModificationResponse(h.sendRaw(t, raw))
	if err != nil {
		t.Fatalf("ParseSessionModificationResponse: %v", err)
	}
	return resp
}

func createdTEID(t *testing.T, createdPDRs []*ie.IE) uint32 {
	t.Helper()
	if len(createdPDRs) != 1 {
		t.Fatalf("Created PDRs = %d, want 1", len(createdPDRs))
	}
	children, _ := createdPDRs[0].Children()
	f, _, err := ie.Find(children, ie.TypeFTEID).FTEIDPFCPValue()
	if err != nil {
		t.Fatalf("Created PDR F-TEID: %v", err)
	}
	return f.TEID
}

func assertFailedRule(t *testing.T, cause uint8, failed *ie.IE, wantType uint8, wantID uint32) {
	t.Helper()
	if cause != ie.CauseRuleCreationFailure {
		t.Fatalf("cause = %d, want %d (Rule creation/modification Failure)", cause, ie.CauseRuleCreationFailure)
	}
	if failed == nil {
		t.Fatal("Cause 73 without the Failed Rule ID the response table requires")
	}
	if rt, id, err := failed.FailedRuleIDValue(); err != nil || rt != wantType || id != wantID {
		t.Fatalf("Failed Rule ID = type %d id %d err %v, want type %d id %d", rt, id, err, wantType, wantID)
	}
}

// TestSessionEstablishment_DataplaneFailureRejected is audit H-4: a session
// the dataplane cannot install must be rejected (Cause 73 + Failed Rule ID,
// Table 7.5.3.1-1), not accepted with no forwarding behind it — and every
// resource it took (TEID, SEID, partial dataplane state) released.
func TestSessionEstablishment_DataplaneFailureRejected(t *testing.T) {
	h := newHarness(t)
	h.associate(t)
	comp := &stubCompiler{installErr: &RuleFailure{RuleType: ie.RuleIDTypePDR, RuleID: 1, Err: errors.New("map full")}}
	h.srv.SetCompiler(comp)

	resp := establishDefault(t, h)
	cause, _ := resp.Cause.CauseValue()
	assertFailedRule(t, cause, resp.FailedRuleID, ie.RuleIDTypePDR, 1)
	if resp.UPFSEID != nil {
		t.Fatal("rejected establishment carried a UP F-SEID")
	}
	if n := h.srv.SessionCount(); n != 0 {
		t.Fatalf("SessionCount = %d, want 0", n)
	}
	comp.mu.Lock()
	installed := comp.installed[0]
	removed := comp.removed
	comp.mu.Unlock()
	if len(removed) != 1 || removed[0] != installed.UPSEID {
		t.Fatalf("partial dataplane state not cleaned up: removed=%v", removed)
	}
	if teidInUse(h.srv.teids, installed.PDRs[1].LocalTEID) {
		t.Fatal("the rejected session's TEID is still allocated")
	}
	if seidInUse(h.srv.seids, installed.UPSEID) {
		t.Fatal("the rejected session's SEID is still allocated")
	}
}

// TestSessionEstablishment_UnattributedDataplaneFailure: a failure the
// compiler cannot attribute to a rule is Cause 77 System failure, which
// needs no Failed Rule ID.
func TestSessionEstablishment_UnattributedDataplaneFailure(t *testing.T) {
	h := newHarness(t)
	h.associate(t)
	h.srv.SetCompiler(&stubCompiler{installErr: errors.New("bpf: not loaded")})
	resp := establishDefault(t, h)
	if cause, _ := resp.Cause.CauseValue(); cause != ie.CauseSystemFailure || resp.FailedRuleID != nil {
		t.Fatalf("cause=%d failedRule=%v, want System failure without Failed Rule ID", cause, resp.FailedRuleID)
	}
}

// TestSessionModification_FailedStepLeavesSessionUnchanged is audit H-3: a
// request whose Update FAR and Create PDR succeed but whose Create QER is
// malformed must change nothing — the FAR keeps its action, the new PDR
// does not appear, and the TEID it was given is released.
func TestSessionModification_FailedStepLeavesSessionUnchanged(t *testing.T) {
	h := newHarness(t)
	h.associate(t)
	resp := establishDefault(t, h)
	up, _ := resp.UPFSEID.FSEIDValue()

	mod := modify(t, h, up.SEID, message.SessionModificationRequestParams{
		UpdateFARs: []*ie.IE{ie.NewUpdateFAR(ie.NewFARID(1), ie.NewApplyAction(ie.ApplyActionDROP))},
		CreatePDRs: []*ie.IE{ie.NewCreatePDR(ie.NewPDRID(3), ie.NewPrecedence(100),
			ie.NewPDI(ie.NewSourceInterface(ie.InterfaceAccess), ie.NewFTEIDChoose()), ie.NewFARID(1))},
		CreateQERs: []*ie.IE{ie.NewCreateQER()}, // no QER ID: rejected after the Create PDR
	})
	if cause, _ := mod.Cause.CauseValue(); cause == ie.CauseRequestAccepted {
		t.Fatal("malformed Create QER accepted")
	}
	sess, _ := h.srv.Session(up.SEID)
	if sess.FARs[1].ApplyAction != ie.ApplyActionFORW {
		t.Fatalf("FAR 1 ApplyAction = %#x, want FORW — the Update FAR of a rejected request was kept", sess.FARs[1].ApplyAction)
	}
	if _, ok := sess.PDRs[3]; ok {
		t.Fatal("PDR 3 from a rejected request was kept")
	}
	// The only TEIDs in use are the original uplink PDR's.
	h.srv.mu.Lock()
	for id, pdr := range h.srv.sessions[up.SEID].PDRs {
		if pdr.LocalTEID != 0 && !teidInUse(h.srv.teids, pdr.LocalTEID) {
			t.Errorf("PDR %d's TEID was freed", id)
		}
	}
	h.srv.mu.Unlock()
}

// TestSessionModification_FailedRemoveKeepsTEID: a Remove PDR in a request
// that later fails must not free the PDR's TEID (before the fix it was
// freed immediately, leaving a live PDR whose TEID could be handed to
// another session).
func TestSessionModification_FailedRemoveKeepsTEID(t *testing.T) {
	h := newHarness(t)
	h.associate(t)
	resp := establishDefault(t, h)
	up, _ := resp.UPFSEID.FSEIDValue()
	before, _ := h.srv.Session(up.SEID)
	teidOfPDR1 := before.PDRs[1].LocalTEID

	mod := modify(t, h, up.SEID, message.SessionModificationRequestParams{
		RemovePDRs: []*ie.IE{ie.NewRemovePDR(ie.NewPDRID(1))},
		RemoveFARs: []*ie.IE{ie.NewRemoveFAR()}, // no FAR ID: rejected after the Remove PDR
	})
	if cause, _ := mod.Cause.CauseValue(); cause == ie.CauseRequestAccepted {
		t.Fatal("malformed Remove FAR accepted")
	}
	after, _ := h.srv.Session(up.SEID)
	if _, ok := after.PDRs[1]; !ok {
		t.Fatal("PDR 1 removed by a rejected request")
	}
	if !teidInUse(h.srv.teids, teidOfPDR1) {
		t.Fatal("PDR 1's TEID was freed by a rejected request")
	}
}

// TestSessionModification_SuccessfulRemoveFreesTEID: the deferred release
// still happens when the request succeeds.
func TestSessionModification_SuccessfulRemoveFreesTEID(t *testing.T) {
	h := newHarness(t)
	h.associate(t)
	resp := establishDefault(t, h)
	up, _ := resp.UPFSEID.FSEIDValue()
	mod := modify(t, h, up.SEID, message.SessionModificationRequestParams{
		CreatePDRs: []*ie.IE{ie.NewCreatePDR(ie.NewPDRID(3), ie.NewPrecedence(100),
			ie.NewPDI(ie.NewSourceInterface(ie.InterfaceAccess), ie.NewFTEIDChoose()), ie.NewFARID(1))},
	})
	t3 := createdTEID(t, mod.CreatedPDRs)
	mod = modify(t, h, up.SEID, message.SessionModificationRequestParams{RemovePDRs: []*ie.IE{ie.NewRemovePDR(ie.NewPDRID(3))}})
	if cause, _ := mod.Cause.CauseValue(); cause != ie.CauseRequestAccepted {
		t.Fatalf("Remove PDR cause = %d", cause)
	}
	if teidInUse(h.srv.teids, t3) {
		t.Fatal("removed PDR's TEID still allocated after a successful request")
	}
}

// TestSessionModification_DataplaneFailureRestoresOld is audit H-4 for
// modifications: when the dataplane rejects the new rules, the request is
// rejected (Cause 73 + Failed Rule ID, Table 7.5.5.1-1), the stored session
// is unchanged, and the old rules are re-applied to the dataplane.
func TestSessionModification_DataplaneFailureRestoresOld(t *testing.T) {
	h := newHarness(t)
	h.associate(t)
	comp := &stubCompiler{}
	h.srv.SetCompiler(comp)
	resp := establishDefault(t, h)
	up, _ := resp.UPFSEID.FSEIDValue()

	comp.mu.Lock()
	comp.updateErrs = []error{&RuleFailure{RuleType: ie.RuleIDTypePDR, RuleID: 1, Err: errors.New("map update failed")}}
	comp.mu.Unlock()
	mod := modify(t, h, up.SEID, message.SessionModificationRequestParams{
		UpdateFARs: []*ie.IE{ie.NewUpdateFAR(ie.NewFARID(1), ie.NewApplyAction(ie.ApplyActionDROP))},
	})
	cause, _ := mod.Cause.CauseValue()
	assertFailedRule(t, cause, mod.FailedRuleID, ie.RuleIDTypePDR, 1)

	if sess, _ := h.srv.Session(up.SEID); sess.FARs[1].ApplyAction != ie.ApplyActionFORW {
		t.Fatalf("stored FAR 1 = %#x, want FORW (unchanged)", sess.FARs[1].ApplyAction)
	}
	comp.mu.Lock()
	defer comp.mu.Unlock()
	if len(comp.updated) != 2 {
		t.Fatalf("UpdateSession calls = %d, want 2 (new rules, then restore)", len(comp.updated))
	}
	if comp.updated[0].FARs[1].ApplyAction != ie.ApplyActionDROP || comp.updated[1].FARs[1].ApplyAction != ie.ApplyActionFORW {
		t.Fatal("dataplane was not restored to the old FAR")
	}
}

// TestSessionModification_UnsupportedNetworkInstanceFailedRuleID: the
// Create FAR rejection carries the Failed Rule ID Table 7.5.5.1-1 requires.
func TestSessionModification_UnsupportedNetworkInstanceFailedRuleID(t *testing.T) {
	h := newHarness(t)
	h.srv.SetSupportedNetworkInstances([]string{"internet"})
	h.associate(t)
	resp := establish(t, h, 0xC0FFEE, []*ie.IE{uplinkPDR()}, []*ie.IE{uplinkFARWithNI("internet")})
	up, _ := resp.UPFSEID.FSEIDValue()
	mod := modify(t, h, up.SEID, message.SessionModificationRequestParams{
		CreateFARs: []*ie.IE{ie.NewCreateFAR(ie.NewFARID(7), ie.NewApplyAction(ie.ApplyActionFORW),
			ie.NewForwardingParameters(ie.NewDestinationInterface(ie.InterfaceCore), ie.NewNetworkInstance("roaming")))},
	})
	cause, _ := mod.Cause.CauseValue()
	assertFailedRule(t, cause, mod.FailedRuleID, ie.RuleIDTypeFAR, 7)
}
