// Package session holds SMF-side PDN session/bearer state for the S5/S8-C
// session lifecycle (Stage A Phase 2). In-memory only — no
// checkpoint/reconcile/restore machinery; a process restart relies on the
// GTPv2-C restart-counter/Recovery IE mechanism (internal/smf/recovery,
// TS 29.274 §7.1.1/§7.1.2) for peers to detect it, not on reloading
// session state from local storage.
package session

import (
	"fmt"
	"net/netip"
	"sync"
	"time"

	"vectorcore-upf/internal/smf/dataplane"
	"vectorcore-upf/internal/smf/policy"
)

// FTEID is a control-plane F-TEID (TEID + IPv4) stored in session state.
type FTEID struct {
	TEID uint32
	IPv4 netip.Addr
}

// AccessType identifies which GTPv2-C access front-end a session was
// established over — S5/S8-C (3GPP E-UTRAN via SGW), S2b (untrusted
// non-3GPP/ePDG), or S2a (trusted non-3GPP/TWAN). This is the "Interface
// type" component of TS 29.274 Rel-15 §7.2.1's re-attach collision key —
// quoted directly from docs/specs/29274-f90.docx: "the existing PDN
// connection context is identified with the triplet [IMSI, EPS Bearer ID,
// Interface type], where applicable Interface type here is S2a TWAN GTP-C
// interface or S2b ePDG GTP-C interface or S5/S8 SGW GTP-C interface."
// Manager's primary key is that full triplet, [IMSI, AccessType, default
// EBI] (see sessionKey). A UE may legitimately hold several PDN
// connections on one AccessType (e.g. "internet" and "ims" over S5/S8-C)
// and simultaneous sessions across different AccessTypes (e.g. S5/S8-C
// cellular data and S2b VoWiFi voice at the same time) — see
// docs/compliance/c1-multi-pdn-collision-key-fix.md (which restored EBI to
// the key) and docs/compliance/gtpc-consolidation-and-collision-key-fix.md
// (which stopped cross-access-type eviction).
type AccessType uint8

const (
	AccessTypeS5S8 AccessType = iota
	AccessTypeS2B
	AccessTypeS2A
	// AccessTypeN1N2 (Stage G Phase 16) is a 5G session established via
	// Nsmf_PDUSession SBI (TS 29.502) carrying N1 NAS-SM content (TS
	// 24.501) — the N1/N2 front-end itself does not exist yet (Phase
	// 16b). Shares the [IMSI, AccessType, EBI] session key with the other
	// three access types; the real TS 23.502 5G uniqueness model is
	// [SUPI, PDU Session ID], which that front-end can map onto this key
	// by carrying the PDU Session ID in the EBI slot — to be confirmed
	// when Phase 16b builds it. Its own AccessType bucket guarantees a 5G
	// session can never collide with a 4G session's bearer.
	AccessTypeN1N2
)

// String returns the same access-type name this project's log lines and
// error messages have always used per front-end ("S5/S8-C", "S2b", "S2a").
func (a AccessType) String() string {
	switch a {
	case AccessTypeS5S8:
		return "S5/S8-C"
	case AccessTypeS2B:
		return "S2b"
	case AccessTypeS2A:
		return "S2a"
	case AccessTypeN1N2:
		return "N1N2"
	default:
		return "unknown access type"
	}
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

	// AccessType (Stage D gtpc consolidation) is which GTPv2-C access
	// front-end this session was established over — part of Manager's
	// primary key alongside IMSI, per TS 29.274 §7.2.1's collision-key
	// triplet (see AccessType's doc comment). Set once at session
	// construction, never mutated.
	AccessType AccessType

	// PDNType is ie.PDNTypeIPv4/IPv6/IPv4v6 (Stage E Phase 13) — Non-IP is
	// still rejected before a Session is ever created.
	PDNType uint8
	UEIP    netip.Addr
	// UEIPv6 (Stage E Phase 13) is this session's allocated /64 prefix
	// address, valid when PDNType is IPv6 or IPv4v6.
	UEIPv6 netip.Addr
	// UEIPv6Prefix is the prefix exactly as allocated from the APN's
	// ippool.Pool6 — what release must hand back. TS 23.401 Rel-15
	// §5.3.1.2.2: "it is the PDN GW responsibility to allocate and release
	// the IPv6 prefix." Invalid when PDNType is IPv4.
	UEIPv6Prefix netip.Prefix

	DefaultEBI uint8
	BearerQoS  BearerQoS

	// SGWControlFTEID is the SGW's Sender F-TEID (instance 0) from the
	// Create Session Request — the SGW's S5/S8-C address, used per rule C4
	// as the header TEID on any response/request this SMF sends to the
	// SGW for this session. A Modify Bearer Request after an SGW
	// relocation replaces it (audit M-1, see Manager.RelocateSGW), so
	// after Put read it only via Manager.SGWControl.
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
	// this phase's own logic. Replaced by Manager.RelocateSGW (audit M-1).
	SGWUserPlaneFTEID FTEID

	// UPFProvisioned is this session's user-plane state as returned by a
	// dataplane.Provisioner: the node's own PGW-U-role S5/S8-U F-TEID for
	// the default bearer, plus the PFCP SEID needed to address the UPF
	// session for release (Stage A Phase 3 — see internal/smf/dataplane).
	UPFProvisioned dataplane.Provisioned

	ChargingID uint32

	// GxSessionID is the Diameter Session-Id this session's Gx session was
	// established under (Stage C Phase 9, internal/smf/gx), or empty if
	// Gx is disabled or CCR-I failed and the session proceeded on Stage
	// B's static policy instead (see internal/config/smf.GxConfig's
	// Fallback field). Needed to send CCR-T on Delete Session and to
	// correlate an inbound RAR to this session.
	GxSessionID string

	// GySessionID is the Diameter Session-Id this session's Gy (Online
	// Charging) session was established under (Stage C Phase 10b,
	// internal/smf/gy), or empty if Gy is disabled or CCR-I failed and the
	// session proceeded on the APN's static ChargingConfig.
	// InitialVolumeQuotaBytes instead. Needed to send CCR-U (on a PFCP
	// Session Report) and CCR-T (on Delete Session).
	GySessionID string
	// S6bSessionID (Stage D Phase 11b) is the Diameter Session-Id this
	// S2b session's S6b authorization was established under
	// (internal/smf/s6b), or empty if S6b authorization is disabled for
	// this APN/deployment. Needed to send STR on Delete Session (TS
	// 29.273 §9.2.2.3.1) — unlike Gx/Gy, no index is kept for this field:
	// nothing looks a session up by its S6b Session-Id (S6b has no
	// RAR-equivalent server-initiated push in this project's scope; an
	// AAA-server-initiated Abort-Session-Request is explicitly out of
	// scope, see internal/smf/s6b's doc comment).
	S6bSessionID string
	// EstablishedAt (Stage C Phase 10c) is when this session's Create
	// Session Request was accepted — used to compute RFC 2866 §5.7's
	// Acct-Session-Time ("how many seconds the user has received service
	// for") on RADIUS Accounting-Stop, by internal/smf/radius's caller.
	// Set once at session construction, never mutated.
	EstablishedAt time.Time
	// RadiusStarted (audit M-4) is closed once RADIUS Accounting-Start has
	// been sent, or abandoned; nil when the APN has no RADIUS accounting.
	// Accounting-Start runs after the Create Session Response, so the
	// release waits on it before Accounting-Stop, keeping Start before Stop
	// at the accounting server. Shared by copies and moved with a handover.
	RadiusStarted chan struct{}
	// GyCCRequestNumber is this session's next Gy CC-Request-Number (RFC
	// 4006 §8.2: "the request number... starts from zero and is
	// incremented by one for each subsequent request"). CCR-I always uses
	// 0 (see internal/smf/gy.Client.SendCCRI), so a session with a Gy
	// session is created with 1 here. Mutated after Put by concurrent
	// usage-report and teardown goroutines: read and advance it only via
	// Manager.NextGyCCRequestNumber.
	GyCCRequestNumber uint32

	// handedOver (audit M-2) is set by TransferPDN when this session's PDN
	// connection — IP lease, PFCP session, Gx/Gy/S6b sessions, Charging ID
	// — has moved to a session on another access (a handover between 3GPP
	// and non-3GPP access, TS 23.402 §8.6). The session itself stays
	// indexed (its peer still addresses it by SMFControlTEID until it is
	// released) but owns only its access leg: its control TEID and its
	// uplink PDR. Read it via Manager.HandedOver; written only under m.mu.
	handedOver bool

	// sgwRelocated (audit M-1) is set once a Modify Bearer Request has
	// moved this PDN connection to a different SGW (see RelocateSGW).
	// Written only under m.mu.
	sgwRelocated bool

	// Bearer binding state (audit M-15, TS 23.203 §6.1.1.4), written only
	// under m.mu:
	//   - pccRules: the PCC rules installed for this PDN connection — Gx
	//     installs/removes, or the fallback local policy's rule — by name;
	//   - failedRules: those the bearer binding function could not bind
	//     (a rejected Create/Update Bearer, too many packet filters), kept
	//     until the rule changes so a failure is not retried in a loop;
	//   - binding/bindAgain: one binding run at a time per session (it
	//     subsumes audit M-16's single-bearer reservation); a change during
	//     a run asks for another pass.
	pccRules    map[string]policy.DynamicRule
	failedRules map[string]bool
	binding     bool
	bindAgain   bool

	// apnAMBR is the APN-AMBR in force (audit M-3) — the PCRF's, else the
	// subscribed one (capped by local policy when Gx failed) — and
	// wantAPNAMBR a newer value a RAR authorized that the binding run has
	// not applied yet. Set before Put via SetInitialAPNAMBR's caller (the
	// Session literal), then only under m.mu.
	apnAMBR     *policy.AMBR
	wantAPNAMBR *policy.AMBR

	// SecondaryRATUsage (audit M-1) is the running total of the Secondary
	// RAT Usage Data Reports received for this PDN connection, one entry
	// per Secondary RAT Type. Not charged yet (audit M-19). Mutated post-Put
	// under m.mu by RecordSecondaryRATUsage; read it from All's copies.
	SecondaryRATUsage []SecondaryRATUsage

	// DedicatedBearers are this session's dedicated bearers (Stage B
	// Phase 8; any number since audit M-15), each binding the PCC rules
	// with one QCI and ARP. Mutated post-Put under m.mu
	// (PutDedicatedBearer/RemoveDedicatedBearer); read them via
	// Manager.DedicatedBearers or All's copies.
	DedicatedBearers []DedicatedBearer
}

// DedicatedBearer is one dedicated bearer's SMF-side state (Stage B Phase
// 8) — the session-scoped analogue of DefaultEBI/BearerQoS/UPFProvisioned
// above, for the bearer the SMF itself originates (TS 23.401 §4.7.3: the
// PDN GW, based on local policy) rather than one signaled by the SGW/MME.
type DedicatedBearer struct {
	EBI uint8 // assigned by the MME in the Create Bearer Response, relayed back via the SGW
	// Slot is the bearer's UPF rule slot within the PFCP session (1-15,
	// audit M-15; see internal/smf/dataplane's per-bearer rule IDs).
	Slot         uint8
	QCI          uint8
	PCI, PVI, PL uint8
	// GBR/MBR are the sums over the bound rules (TS 29.212 §4.5.5.3).
	GBRUL, GBRDL uint64
	MBRUL, MBRDL uint64
	// UplinkFTEID is the UPF's PGW-U-role S5/S8-U F-TEID for this
	// bearer (dataplane.PFCPProvisioner.ProvisionBearer's result) — the
	// dedicated-bearer analogue of UPFProvisioned.FTEID above. There is
	// no separate SEID: a dedicated bearer lives inside the same PFCP
	// session as the default bearer (UPFProvisioned.SEID), added via PFCP
	// Session Modification, not a new Session Establishment.
	UplinkFTEID FTEID
	// SGWUserPlaneFTEID is the SGW-U's S5/S8-U F-TEID for this bearer
	// (Create Bearer Response, or a later Modify Bearer Request).
	SGWUserPlaneFTEID FTEID
	// ChargingID is the bearer's own (TS 32.251 §5.1.3: dedicated bearers
	// "are each assigned with their own "IP-CAN bearer charging
	// identifier""), sent in the Create Bearer Request (TS 29.274 Table
	// 7.2.3-2) — audit M-15.
	ChargingID uint32
	// Rules are the PCC rules bound to this bearer (audit M-15).
	Rules []BoundRule
}

// Key is the bearer's binding key (QCI and ARP).
func (b DedicatedBearer) Key() policy.BindingKey {
	return policy.BindingKey{QCI: b.QCI, PL: b.PL, PCI: b.PCI, PVI: b.PVI}
}

// BoundRule is one PCC rule bound to a dedicated bearer: its definition as
// bound, and the TFT packet filter identifier and evaluation precedence
// given to each of its Flows (same order).
type BoundRule struct {
	Rule        policy.DynamicRule
	FilterIDs   []uint8
	Precedences []uint8
}

func copyBearers(in []DedicatedBearer) []DedicatedBearer {
	if in == nil {
		return nil
	}
	out := make([]DedicatedBearer, len(in))
	for i, b := range in {
		out[i] = b
		out[i].Rules = make([]BoundRule, len(b.Rules))
		for j, r := range b.Rules {
			out[i].Rules[j] = BoundRule{Rule: copyRule(r.Rule),
				FilterIDs: append([]uint8(nil), r.FilterIDs...), Precedences: append([]uint8(nil), r.Precedences...)}
		}
	}
	return out
}

func copyRule(r policy.DynamicRule) policy.DynamicRule {
	r.Flows = append([]policy.Flow(nil), r.Flows...)
	return r
}

// SecondaryRATUsage totals the Secondary RAT Usage Data Reports (TS 29.274
// §8.132) of one Secondary RAT Type for a session (audit M-1). TS 32.251
// §5.2.1.11.1: "The uplink and downlink data volumes for the Secondary RAT
// are reported (from E-UTRAN to EPC) on a per EPS bearer basis."
type SecondaryRATUsage struct {
	RATType uint8
	UL, DL  uint64 // octets
	Reports uint64
	// LastEnd is the latest End timestamp reported.
	LastEnd time.Time
}

// sessionKey is Manager's primary key: TS 29.274 Rel-15 §7.2.1's PDN
// connection collision triplet [IMSI, EPS Bearer ID, Interface type]
// (quoted in AccessType's doc comment), with AccessType as the Interface
// type and ebi as the PDN connection's default bearer EBI. A UE may hold
// several PDN connections on one AccessType at once (e.g. "internet" on
// EBI 5 and "ims" on EBI 6 through the same SGW — the normal VoLTE case),
// and one set per AccessType simultaneously (§7.2.1 NOTE 2: S2a/S2b EBIs
// are independent of S5/S8 EBIs and may overlap in value).
type sessionKey struct {
	imsi       string
	accessType AccessType
	ebi        uint8
}

func keyOf(s *Session) sessionKey {
	return sessionKey{s.IMSI, s.AccessType, s.DefaultEBI}
}

// Manager indexes sessions by [IMSI, AccessType, default EBI] (the session
// key, see sessionKey), by [IMSI, AccessType, dedicated EBI] for sessions
// holding a dedicated bearer (§7.2.1's second collision case, see
// Collision), and by the SMF's own control-plane TEID (how inbound Modify
// Bearer/Delete Session Requests address this session, per
// SMFControlTEID's doc comment above) — TEIDs are drawn from one shared
// namespace across every access front-end (see teid.Allocator's shared
// construction in cmd/vectorcore-smf/main.go), so byLocalT/byGxSID/
// byCPSEID need no AccessType component: they are already
// front-end-unique.
type Manager struct {
	mu          sync.Mutex
	byKey       map[sessionKey]*Session
	byDedicated map[sessionKey]*Session
	byLocalT    map[uint32]*Session
	byGxSID     map[string]*Session
	byCPSEID    map[uint64]*Session
}

// NewManager creates an empty session manager.
func NewManager() *Manager {
	return &Manager{
		byKey:       make(map[sessionKey]*Session),
		byDedicated: make(map[sessionKey]*Session),
		byLocalT:    make(map[uint32]*Session),
		byGxSID:     make(map[string]*Session),
		byCPSEID:    make(map[uint64]*Session),
	}
}

// Put indexes a new session. Returns an error if a session for this exact
// [IMSI, AccessType, DefaultEBI] key already exists — callers must resolve
// the collision first via Collision/Remove (rule C8: no silent overwrite on
// re-attach). A session for the same IMSI with a different default EBI or
// a different AccessType is not a collision — see sessionKey's doc
// comment and docs/compliance/c1-multi-pdn-collision-key-fix.md.
func (m *Manager) Put(sess *Session) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	key := keyOf(sess)
	if _, exists := m.byKey[key]; exists {
		return fmt.Errorf("session: IMSI %s already has an active %s session on EBI %d", sess.IMSI, sess.AccessType, sess.DefaultEBI)
	}
	m.byKey[key] = sess
	m.byLocalT[sess.SMFControlTEID] = sess
	if sess.GxSessionID != "" {
		m.byGxSID[sess.GxSessionID] = sess
	}
	if sess.UPFProvisioned.CPSEID != 0 {
		m.byCPSEID[sess.UPFProvisioned.CPSEID] = sess
	}
	for _, db := range sess.DedicatedBearers {
		m.byDedicated[sessionKey{sess.IMSI, sess.AccessType, db.EBI}] = sess
	}
	return nil
}

// Get returns the session whose default bearer is [imsi, accessType, ebi],
// if any.
func (m *Manager) Get(imsi string, accessType AccessType, ebi uint8) (*Session, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.byKey[sessionKey{imsi, accessType, ebi}]
	return s, ok
}

// Collision resolves a new Create Session Request's [IMSI, EBI, Interface
// type] against existing PDN connections per TS 29.274 Rel-15 §7.2.1:
// "the PGW should delete: - the existing PDN connection context, if the
// Create Session Request collides with the default bearer of an existing
// PDN connection context; - the existing dedicated bearer context, if the
// Create Session Request collides with a dedicated bearer of an existing
// PDN connection context." Returns the colliding session and whether the
// hit was on its dedicated bearer (dedicated=true) rather than its default
// bearer; (nil, false) if there is no collision.
func (m *Manager) Collision(imsi string, accessType AccessType, ebi uint8) (sess *Session, dedicated bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	key := sessionKey{imsi, accessType, ebi}
	if s, ok := m.byKey[key]; ok {
		return s, false
	}
	if s, ok := m.byDedicated[key]; ok {
		return s, true
	}
	return nil, false
}

// GetByTEID returns the session addressed by this SMF's own control-plane
// TEID (how the SGW addresses Modify Bearer/Delete Session Requests).
func (m *Manager) GetByTEID(t uint32) (*Session, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.byLocalT[t]
	return s, ok
}

// GetByGxSessionID returns the session whose Gx session (Stage C Phase 9,
// internal/smf/gx) matches gxSessionID — how a PCRF-initiated RAR is
// correlated to a session (TS 29.212 §5.6.4's RAR carries only the
// Session-Id, not the IMSI).
func (m *Manager) GetByGxSessionID(gxSessionID string) (*Session, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.byGxSID[gxSessionID]
	return s, ok
}

// GetByCPSEID returns the session whose UPFProvisioned.CPSEID (this SMF's
// own PFCP SEID for the session, Stage C Phase 10b) matches cpSEID — how
// an inbound PFCP Session Report Request's header SEID (TS 29.244 Rel-15
// §7.2.2.4.1: set to the value "previously provided by the receiving
// node", i.e. the CP's own SEID) is correlated back to a session so its
// usage can be reported to Gy. Mirrors GetByGxSessionID's shape.
func (m *Manager) GetByCPSEID(cpSEID uint64) (*Session, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.byCPSEID[cpSEID]
	return s, ok
}

// Remove unindexes sess and reports whether it did so. Identity-checked:
// it only removes sess itself, never a different session that has since
// been Put under the same key (e.g. a Delete Session Request racing a
// re-attach for the same [IMSI, AccessType, EBI]), so exactly one caller
// gets true and owns releasing sess's IP lease, TEIDs, and dataplane state.
func (m *Manager) Remove(sess *Session) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.removeLocked(sess)
}

// RemoveWhere removes every session for which match returns true, in one
// step, and returns them (the live sessions, not All's copies) for the
// caller to release (audit H-1: all PDN connections of a restarted or
// unreachable peer, or of a UPF that lost them). match runs with the
// manager locked and must only read the session.
func (m *Manager) RemoveWhere(match func(*Session) bool) []*Session {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []*Session
	for _, s := range m.byKey {
		if match(s) {
			out = append(out, s)
		}
	}
	for _, s := range out {
		m.removeLocked(s)
	}
	return out
}

func (m *Manager) removeLocked(sess *Session) bool {
	key := keyOf(sess)
	if m.byKey[key] != sess {
		return false
	}
	delete(m.byKey, key)
	delete(m.byLocalT, sess.SMFControlTEID)
	// A handed-over session's Gx and CP-SEID entries belong to the session
	// its PDN connection moved to (TransferPDN): only remove sess's own.
	if sess.GxSessionID != "" && m.byGxSID[sess.GxSessionID] == sess {
		delete(m.byGxSID, sess.GxSessionID)
	}
	if sess.UPFProvisioned.CPSEID != 0 && m.byCPSEID[sess.UPFProvisioned.CPSEID] == sess {
		delete(m.byCPSEID, sess.UPFProvisioned.CPSEID)
	}
	for _, db := range sess.DedicatedBearers {
		delete(m.byDedicated, sessionKey{sess.IMSI, sess.AccessType, db.EBI})
	}
	return true
}

// IsNon3GPP reports whether a is a non-3GPP access (S2a TWAN, S2b ePDG).
// TS 23.402 §8 handovers move a PDN connection between a non-3GPP access
// and a 3GPP access (S5/S8).
func (a AccessType) IsNon3GPP() bool { return a == AccessTypeS2A || a == AccessTypeS2B }

// FindHandoverSource returns the PDN connection a handover Create Session
// Request on access `to` moves (audit M-2): the session for imsi and apn
// on an access of the other kind — 3GPP (S5/S8) for a non-3GPP target,
// non-3GPP (S2a/S2b) for a 3GPP target — that has not itself already been
// handed over. TS 23.402 §8.2.1.1 step 9: the PDN GW returns "the IP
// address or the prefix that was assigned to the UE while it was
// connected to the non-3GPP IP access"; the request identifies the PDN
// connection by IMSI and APN (the target access's EBI is independent,
// TS 29.274 §7.2.1 NOTE 2).
func (m *Manager) FindHandoverSource(imsi, apn string, to AccessType) *Session {
	if to == AccessTypeN1N2 {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for k, s := range m.byKey {
		if k.imsi != imsi || s.APN != apn || s.handedOver || s.AccessType == AccessTypeN1N2 {
			continue
		}
		if s.AccessType.IsNon3GPP() != to.IsNon3GPP() {
			return s
		}
	}
	return nil
}

// TransferPDN moves from's PDN connection to to (audit M-2) atomically:
// to is indexed as the owner of the Gx session and PFCP CP-SEID (so RARs
// and usage reports reach it), inherits from's Gy CC-Request-Number, and
// from is marked handed over. from stays indexed by its own key and
// control TEID until it is Removed. Fails, changing nothing, if from is
// no longer active (released concurrently) or already handed over, or
// if to's key is taken. from's dedicated bearer, which belongs to the old
// access, is dropped from the index (the caller removes its user plane).
func (m *Manager) TransferPDN(from, to *Session) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.byKey[keyOf(from)] != from || from.handedOver {
		return fmt.Errorf("session: IMSI %s %s session on EBI %d is no longer active", from.IMSI, from.AccessType, from.DefaultEBI)
	}
	key := keyOf(to)
	if _, exists := m.byKey[key]; exists {
		return fmt.Errorf("session: IMSI %s already has an active %s session on EBI %d", to.IMSI, to.AccessType, to.DefaultEBI)
	}
	to.GyCCRequestNumber = from.GyCCRequestNumber
	m.byKey[key] = to
	m.byLocalT[to.SMFControlTEID] = to
	if to.GxSessionID != "" {
		m.byGxSID[to.GxSessionID] = to
	}
	if to.UPFProvisioned.CPSEID != 0 {
		m.byCPSEID[to.UPFProvisioned.CPSEID] = to
	}
	for _, db := range from.DedicatedBearers {
		delete(m.byDedicated, sessionKey{from.IMSI, from.AccessType, db.EBI})
	}
	from.DedicatedBearers = nil
	// The PCC rules and APN-AMBR belong to the PDN connection (audit
	// M-15): they move with it, and the new access binds them anew.
	to.pccRules, to.failedRules, to.apnAMBR, to.wantAPNAMBR = from.pccRules, nil, from.apnAMBR, from.wantAPNAMBR
	from.pccRules, from.failedRules, from.wantAPNAMBR = nil, nil, nil
	from.handedOver = true
	return nil
}

// HandedOver reports whether sess's PDN connection has moved to another
// access (see TransferPDN), so releasing sess must release only its
// access leg.
func (m *Manager) HandedOver(sess *Session) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return sess.handedOver
}

// Len returns the number of active sessions, across every AccessType.
func (m *Manager) Len() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.byKey)
}

// PutDedicatedBearer records db on sess (audit M-15), replacing the
// bearer with the same EBI, and maintains the dedicated-EBI collision
// index Collision reads. Returns false, recording nothing, if sess is no
// longer the active session (e.g. a re-attach raced the bearer's
// creation) or its PDN connection has been handed over to another access
// (audit F-16: the creation raced the handover).
func (m *Manager) PutDedicatedBearer(sess *Session, db DedicatedBearer) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.byKey[keyOf(sess)] != sess || sess.handedOver {
		return false
	}
	db = copyBearers([]DedicatedBearer{db})[0]
	for i := range sess.DedicatedBearers {
		if sess.DedicatedBearers[i].EBI == db.EBI {
			sess.DedicatedBearers[i] = db
			return true
		}
	}
	sess.DedicatedBearers = append(sess.DedicatedBearers, db)
	m.byDedicated[sessionKey{sess.IMSI, sess.AccessType, db.EBI}] = sess
	return true
}

// RemoveDedicatedBearer removes sess's dedicated bearer ebi and returns
// it, or false if sess has none with that EBI.
func (m *Manager) RemoveDedicatedBearer(sess *Session, ebi uint8) (DedicatedBearer, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for i, b := range sess.DedicatedBearers {
		if b.EBI != ebi {
			continue
		}
		sess.DedicatedBearers = append(sess.DedicatedBearers[:i:i], sess.DedicatedBearers[i+1:]...)
		if m.byDedicated[sessionKey{sess.IMSI, sess.AccessType, ebi}] == sess {
			delete(m.byDedicated, sessionKey{sess.IMSI, sess.AccessType, ebi})
		}
		return b, true
	}
	return DedicatedBearer{}, false
}

// DedicatedBearers returns a copy of sess's dedicated bearers.
func (m *Manager) DedicatedBearers(sess *Session) []DedicatedBearer {
	m.mu.Lock()
	defer m.mu.Unlock()
	return copyBearers(sess.DedicatedBearers)
}

// DedicatedBearer returns a copy of sess's dedicated bearer ebi.
func (m *Manager) DedicatedBearer(sess *Session, ebi uint8) (DedicatedBearer, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, b := range sess.DedicatedBearers {
		if b.EBI == ebi {
			return copyBearers([]DedicatedBearer{b})[0], true
		}
	}
	return DedicatedBearer{}, false
}

// UpdatePCCRules installs (a rule with an existing name replaces it — TS
// 29.212 §4.5.2.0: "To install or modify a PCRF-provisioned PCC rule")
// and removes PCC rules of sess. A changed or removed rule loses its
// failed mark, so the binding function tries it again. Reports whether
// anything changed.
func (m *Manager) UpdatePCCRules(sess *Session, install []policy.DynamicRule, remove []string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	changed := false
	for _, name := range remove {
		if _, ok := sess.pccRules[name]; ok {
			delete(sess.pccRules, name)
			delete(sess.failedRules, name)
			changed = true
		}
	}
	for _, r := range install {
		if sess.pccRules == nil {
			sess.pccRules = map[string]policy.DynamicRule{}
		}
		sess.pccRules[r.Name] = copyRule(r)
		delete(sess.failedRules, r.Name)
		changed = true
	}
	return changed
}

// PCCRules returns sess's installed PCC rules and which of them failed to
// bind.
func (m *Manager) PCCRules(sess *Session) (rules []policy.DynamicRule, failed map[string]bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	failed = make(map[string]bool, len(sess.failedRules))
	for n := range sess.failedRules {
		failed[n] = true
	}
	for _, r := range sess.pccRules {
		rules = append(rules, copyRule(r))
	}
	return rules, failed
}

// FailRules marks PCC rules of sess as not bindable until they change.
func (m *Manager) FailRules(sess *Session, names ...string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, n := range names {
		if _, ok := sess.pccRules[n]; !ok {
			continue
		}
		if sess.failedRules == nil {
			sess.failedRules = map[string]bool{}
		}
		sess.failedRules[n] = true
	}
}

// StartBinding reports whether the caller should run sess's bearer
// binding now: false if a run is already in progress, which is then asked
// to make another pass (audit M-15/M-16: one binding run per session).
func (m *Manager) StartBinding(sess *Session) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if sess.binding {
		sess.bindAgain = true
		return false
	}
	sess.binding = true
	return true
}

// BindingDone ends a binding pass and reports whether another was asked
// for meanwhile; if not, the run is over.
func (m *Manager) BindingDone(sess *Session) (again bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if sess.bindAgain {
		sess.bindAgain = false
		return true
	}
	sess.binding = false
	return false
}

// APNAMBR returns the APN-AMBR in force for sess (nil: none) and a newer
// authorized value still to apply (nil: none) — audit M-3.
func (m *Manager) APNAMBR(sess *Session) (current, want *policy.AMBR) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return copyAMBR(sess.apnAMBR), copyAMBR(sess.wantAPNAMBR)
}

// SetInitialAPNAMBR sets the APN-AMBR a session starts with, before Put.
func (s *Session) SetInitialAPNAMBR(a *policy.AMBR) { s.apnAMBR = copyAMBR(a) }

// WantAPNAMBR records a newly authorized APN-AMBR for the binding run to
// apply; reports whether it differs from the one in force.
func (m *Manager) WantAPNAMBR(sess *Session, a policy.AMBR) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if sess.apnAMBR != nil && *sess.apnAMBR == a {
		sess.wantAPNAMBR = nil
		return false
	}
	sess.wantAPNAMBR = &a
	return true
}

// AppliedAPNAMBR records that a (the value WantAPNAMBR asked for) is now
// in force; a failed attempt passes ok=false and keeps the old value (TS
// 29.212 §4.5.5.7: "the PCEF shall retain the existing QoS per APN").
func (m *Manager) AppliedAPNAMBR(sess *Session, a policy.AMBR, ok bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if sess.wantAPNAMBR != nil && *sess.wantAPNAMBR == a {
		sess.wantAPNAMBR = nil
	}
	if ok {
		sess.apnAMBR = &a
	}
}

func copyAMBR(a *policy.AMBR) *policy.AMBR {
	if a == nil {
		return nil
	}
	c := *a
	return &c
}

// NextGyCCRequestNumber returns sess's next Gy CC-Request-Number and
// advances it, under m.mu — usage reports (CCR-U) and teardown (CCR-T)
// run on different goroutines, and RFC 4006 requires each request in a
// Gy session to carry a distinct number.
func (m *Manager) NextGyCCRequestNumber(sess *Session) uint32 {
	m.mu.Lock()
	defer m.mu.Unlock()
	n := sess.GyCCRequestNumber
	sess.GyCCRequestNumber++
	return n
}

// SGWControl returns sess's current SGW control F-TEID, synchronized
// against RelocateSGW (audit M-1): a Modify Bearer Request on one
// goroutine can move the session to a new SGW while another goroutine
// sends that session a request.
func (m *Manager) SGWControl(sess *Session) FTEID {
	m.mu.Lock()
	defer m.mu.Unlock()
	return sess.SGWControlFTEID
}

// SGWRelocated reports whether a Modify Bearer Request has moved sess to a
// different SGW (see RelocateSGW).
func (m *Manager) SGWRelocated(sess *Session) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return sess.sgwRelocated
}

// RelocateSGW records a Modify Bearer Request's new SGW F-TEIDs for sess
// (audit M-1): the control F-TEID when control is non-nil — a value
// different from the stored one marks an SGW relocation (TS 29.274 Table
// 7.2.7-1: "If the PGW receives this IE and if it finds that its value is
// the same as the earlier received value of this IE for this PDN
// connection, it should interpret this to mean that the SGW has not
// changed") — and the default bearer's SGW-U F-TEID when userPlane is
// non-nil. Returns false, changing nothing, if sess is no longer active.
func (m *Manager) RelocateSGW(sess *Session, control, userPlane *FTEID) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.byKey[keyOf(sess)] != sess {
		return false
	}
	if control != nil {
		if *control != sess.SGWControlFTEID {
			sess.sgwRelocated = true
		}
		sess.SGWControlFTEID = *control
	}
	if userPlane != nil {
		sess.SGWUserPlaneFTEID = *userPlane
	}
	return true
}

// RecordSecondaryRATUsage adds one Secondary RAT Usage Data Report's
// volumes to sess's totals for ratType (audit M-1). Returns false if sess
// is no longer active.
func (m *Manager) RecordSecondaryRATUsage(sess *Session, ratType uint8, ul, dl uint64, end time.Time) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.byKey[keyOf(sess)] != sess {
		return false
	}
	i := 0
	for i < len(sess.SecondaryRATUsage) && sess.SecondaryRATUsage[i].RATType != ratType {
		i++
	}
	if i == len(sess.SecondaryRATUsage) {
		sess.SecondaryRATUsage = append(sess.SecondaryRATUsage, SecondaryRATUsage{RATType: ratType})
	}
	u := &sess.SecondaryRATUsage[i]
	u.UL += ul
	u.DL += dl
	u.Reports++
	if end.After(u.LastEnd) {
		u.LastEnd = end
	}
	return true
}

// SecondaryRATUsageOf returns a copy of sess's Secondary RAT totals.
func (m *Manager) SecondaryRATUsageOf(sess *Session) []SecondaryRATUsage {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]SecondaryRATUsage(nil), sess.SecondaryRATUsage...)
}

// All returns a snapshot copy of every active session, for observability
// (Prometheus session-info metrics, Stage A Phase 6). Each entry is an
// independent copy — Session's
// fields are value types (FTEID, BearerQoS, netip.Addr,
// dataplane.Provisioned) except the slices and pointers mutated post-Put
// (DedicatedBearers, SecondaryRATUsage, the APN-AMBR), which are
// deep-copied below rather than shared; the bearer binding state (PCC
// rules) is not copied — read it via PCCRules.
func (m *Manager) All() []*Session {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]*Session, 0, len(m.byKey))
	for _, s := range m.byKey {
		cp := *s
		cp.SecondaryRATUsage = append([]SecondaryRATUsage(nil), s.SecondaryRATUsage...)
		cp.DedicatedBearers = copyBearers(s.DedicatedBearers)
		cp.pccRules, cp.failedRules = nil, nil
		cp.apnAMBR, cp.wantAPNAMBR = copyAMBR(s.apnAMBR), copyAMBR(s.wantAPNAMBR)
		out = append(out, &cp)
	}
	return out
}
