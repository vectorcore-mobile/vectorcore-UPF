// Package session holds SMF-side PDN session/bearer state for the S5/S8-C
// session lifecycle (Stage A Phase 2). Deliberately small — no
// checkpoint/reconcile/restore machinery (that belongs to Phase 6's SQLite
// persistence), no dedicated-bearer/TFT/QoS-enforcement model (Stage B).
package session

import (
	"fmt"
	"net/netip"
	"sync"

	"vectorcore-upf/internal/smf/dataplane"
)

// FTEID is a control-plane F-TEID (TEID + IPv4) stored in session state.
type FTEID struct {
	TEID uint32
	IPv4 netip.Addr
}

// BearerQoS is the bearer-level QoS parameters carried verbatim from the
// Bearer QoS IE (TS 29.274 Rel-15 §8.15) — stored, not interpreted, same
// approach vectorcore-sgw's bearer.Bearer.QCI field documents (no
// QCI-to-characteristics mapping table is implemented; TS 23.203 would be
// required for that and is out of this phase's scope).
type BearerQoS struct {
	PCI, PVI     uint8
	PL           uint8
	QCI          uint8
	MBRUL, MBRDL uint64
	GBRUL, GBRDL uint64
}

// Session is one PDN connection's SMF-side state.
type Session struct {
	IMSI   string
	MSISDN string // "" if not provided
	MEI    string // "" if not provided
	APN    string

	// PDNType is always ie.PDNTypeIPv4 in this phase — non-IPv4 requests
	// are rejected before a Session is ever created.
	PDNType uint8
	UEIP    netip.Addr

	DefaultEBI uint8
	BearerQoS  BearerQoS

	// SGWControlFTEID is the SGW's Sender F-TEID (instance 0) from the
	// Create Session Request — the SGW's S5/S8-C address, used per rule C4
	// as the header TEID on any response/request this SMF sends to the
	// SGW for this session.
	SGWControlFTEID FTEID

	// SMFControlTEID is this SMF's own S5/S8-C TEID for the session,
	// allocated locally and advertised in the Create Session Response's
	// PGW F-TEID (instance 1). The SGW addresses subsequent Modify
	// Bearer/Delete Session Requests to this TEID (confirmed against
	// vectorcore-sgw's s5c.Client.deleteSession, which sets the DSReq
	// header TEID to sess.PGWControlFTEID.TEID — the SGW's name for what
	// this field is, from its side).
	SMFControlTEID uint32

	// SGWUserPlaneFTEID is the SGW-U's S5/S8-U F-TEID (Bearer Context
	// instance 2 in the request), if the SGW included it. Stored for
	// observability and for Phase 3/4 to hand to the UPF; not used by
	// this phase's own logic.
	SGWUserPlaneFTEID FTEID

	// UPFProvisioned is this session's user-plane state as returned by a
	// dataplane.Provisioner: the node's own PGW-U-role S5/S8-U F-TEID for
	// the default bearer, plus the PFCP SEID needed to address the UPF
	// session for release (Stage A Phase 3 — see internal/smf/dataplane).
	UPFProvisioned dataplane.Provisioned

	ChargingID uint32
}

// Manager indexes sessions by IMSI (the session key) and by the SMF's own
// control-plane TEID (how inbound Modify Bearer/Delete Session Requests
// address this session, per SMFControlTEID's doc comment above).
type Manager struct {
	mu       sync.Mutex
	byIMSI   map[string]*Session
	byLocalT map[uint32]*Session
}

// NewManager creates an empty session manager.
func NewManager() *Manager {
	return &Manager{
		byIMSI:   make(map[string]*Session),
		byLocalT: make(map[uint32]*Session),
	}
}

// Put indexes a new session. Returns an error if a session for this IMSI
// already exists — callers must explicitly Delete the prior session first
// (rule C8: no silent overwrite on re-attach).
func (m *Manager) Put(sess *Session) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, exists := m.byIMSI[sess.IMSI]; exists {
		return fmt.Errorf("session: IMSI %s already has an active session", sess.IMSI)
	}
	m.byIMSI[sess.IMSI] = sess
	m.byLocalT[sess.SMFControlTEID] = sess
	return nil
}

// Get returns the session for imsi, if any.
func (m *Manager) Get(imsi string) (*Session, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.byIMSI[imsi]
	return s, ok
}

// GetByTEID returns the session addressed by this SMF's own control-plane
// TEID (how the SGW addresses Modify Bearer/Delete Session Requests).
func (m *Manager) GetByTEID(t uint32) (*Session, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.byLocalT[t]
	return s, ok
}

// Delete removes a session by IMSI and returns it (so the caller can
// release its IP lease, TEIDs, and dataplane state), or (nil, false) if
// no session exists for imsi.
func (m *Manager) Delete(imsi string) (*Session, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.byIMSI[imsi]
	if !ok {
		return nil, false
	}
	delete(m.byIMSI, imsi)
	delete(m.byLocalT, s.SMFControlTEID)
	return s, true
}

// Len returns the number of active sessions.
func (m *Manager) Len() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.byIMSI)
}
